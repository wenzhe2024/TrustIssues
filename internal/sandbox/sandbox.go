package sandbox

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"trustissues/internal/audit"
	"trustissues/internal/cgroup"
	"trustissues/internal/config"
	"trustissues/internal/gatekeeper"
	"trustissues/internal/preflight"
	"trustissues/internal/quota"
)

func SetProcessName(name string) error {
	b := append([]byte(name), 0)
	return unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&b[0])), 0, 0, 0)
}

func writeBoxShims(cfg *config.Config) string {
	binDir := filepath.Join(cfg.BoxDir(), ".bin")
	_ = os.MkdirAll(binDir, 0o755)
	allowedTools := []string{
		"sh", "bash", "fish", "starship", "env",
		"ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "pwd", "ln", "chmod", "stat",
		"id", "whoami", "uname", "date", "sleep", "kill", "ps", "clear", "tput", "stty",
		"grep", "awk", "sed", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "find", "xargs", "du",
		"tar", "gzip", "gunzip", "curl", "wget", "git", "nano", "vi", "less", "netbird",
		"s6-svscan", "s6-supervise", "true", "false", "test", "[", "echo", "printf", "mktemp", "which",
	}
	for _, name := range allowedTools {
		if target, err := exec.LookPath(name); err == nil {
			dst := filepath.Join(binDir, name)
			_ = os.Remove(dst)
			_ = os.Symlink(target, dst)
		}
	}
	freeScript := fmt.Sprintf("#!/bin/sh\nprintf '               total        used        free\\n'\nprintf 'Mem:         %6dM          0M     %6dM\\n'\n",
		cfg.MemoryMB, cfg.MemoryMB)
	_ = os.WriteFile(filepath.Join(binDir, "free"), []byte(freeScript), 0o755)
	dfScript := fmt.Sprintf("#!/bin/sh\nused_kb=$(du -sk %q 2>/dev/null | awk '{print $1}')\n[ -z \"$used_kb\" ] && used_kb=0\nused_mb=$(( (used_kb + 1023) / 1024 ))\navail_mb=$(( %d - used_mb ))\n[ \"$avail_mb\" -lt 0 ] && avail_mb=0\nprintf 'Filesystem      Size  Used Avail Mounted on\\n'\nprintf 'ti-box        %%5dM %%4dM %%4dM /box\\n' %d \"$used_mb\" \"$avail_mb\"\n",
		cfg.BoxDir(), cfg.DiskMB, cfg.DiskMB)
	_ = os.WriteFile(filepath.Join(binDir, "df"), []byte(dfScript), 0o755)
	return binDir
}

func RunInBox(cfg *config.Config, args []string) error {
	if err := preflight.CheckHost(); err != nil {
		return fmt.Errorf("preflight failed (refusing to run): %w", err)
	}

	log := audit.New(cfg.AuditPath())

	if err := quota.CheckSupport(cfg.BoxDir()); err != nil {
		used, uerr := quota.DirUsageBytes(cfg.BoxDir())
		if uerr == nil && used > cfg.DiskMB*1024*1024 {
			return fmt.Errorf("disk limit exceeded (%d MB used > %d MB limit)", used/(1024*1024), cfg.DiskMB)
		}
		_ = log.Log("LIMIT_MODE", "disk=rlimit_fsize+dircheck (prjquota unavailable)")
	}

	var cg *cgroup.BoxCgroup
	cgName := fmt.Sprintf("%s-%d", config.ProcessName, os.Getpid())
	if c, err := cgroup.Setup(cgName, cfg.MemoryMB, cfg.Cores); err == nil {
		cg = c
		defer cg.Cleanup()
	} else {
		_ = log.Log("LIMIT_MODE", fmt.Sprintf("cpu_mem=rlimit (cgroups v2 unavailable: %v)", err))
	}

	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}

	syncR, syncW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create sync pipe: %w", err)
	}

	childArgs := append([]string{"__exec", cfg.BoxDir()}, args...)
	cmd := exec.Command(self, childArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Dir = cfg.BoxDir()
	cmd.ExtraFiles = []*os.File{syncR}
	shimBin := writeBoxShims(cfg)
	env := []string{
		"PATH=" + shimBin,
		"HOME=" + cfg.BoxDir(),
		"TMPDIR=" + cfg.BoxDir(),
		"TERM=" + os.Getenv("TERM"),
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TI_SYNC_FD=3",
		"TI_DISK_MB=" + strconv.FormatUint(cfg.DiskMB, 10),
	}
	if cg == nil {
		env = append(env, "TI_MEM_MB="+strconv.FormatUint(cfg.MemoryMB, 10))
	}
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
	}

	namespaced := true
	if err := cmd.Start(); err != nil {
		namespaced = false
		_ = log.Log("ISOLATION_MODE", fmt.Sprintf("fallback=uid_drop+seccomp+rlimit (namespaces blocked: %v)", err))
		_ = syncR.Close()
		_ = syncW.Close()

		cmd = exec.Command(self, childArgs...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Dir = cfg.BoxDir()
		fallbackEnv := []string{
			"PATH=" + shimBin,
			"HOME=" + cfg.BoxDir(),
			"TMPDIR=" + cfg.BoxDir(),
			"TERM=" + os.Getenv("TERM"),
			"LANG=C.UTF-8",
			"LC_ALL=C.UTF-8",
			"TI_DISK_MB=" + strconv.FormatUint(cfg.DiskMB, 10),
			"TI_NO_NS=1",
		}
		if cg == nil {
			fallbackEnv = append(fallbackEnv, "TI_MEM_MB="+strconv.FormatUint(cfg.MemoryMB, 10))
		}
		if os.Geteuid() == 0 {
			_ = filepath.WalkDir(cfg.BoxDir(), func(p string, _ fs.DirEntry, err error) error {
				if err == nil {
					_ = os.Chown(p, 65534, 65534)
				}
				return nil
			})
			fallbackEnv = append(fallbackEnv, "TI_DROP_UID=65534")
		}
		cmd.Env = fallbackEnv
		if err2 := cmd.Start(); err2 != nil {
			return fmt.Errorf("start sandboxed child: %w", err2)
		}
	} else {
		_ = syncR.Close()
	}

	if cg != nil {
		if err := cg.AddPID(cmd.Process.Pid); err != nil {
			if namespaced {
				_ = syncW.Close()
			}
			_ = cmd.Process.Kill()
			return fmt.Errorf("attach child to cgroup: %w", err)
		}
	}

	if namespaced {
		pastaCmd, err := gatekeeper.AttachPasta(cmd.Process.Pid)
		if err != nil {
			_ = syncW.Close()
			_ = cmd.Process.Kill()
			return fmt.Errorf("attach pasta gatekeeper (refusing to run): %w", err)
		}
		defer func() {
			if pastaCmd != nil && pastaCmd.Process != nil {
				_ = pastaCmd.Process.Kill()
				_ = pastaCmd.Wait()
			}
		}()

		_, _ = syncW.Write([]byte{1})
		_ = syncW.Close()
	}

	return cmd.Wait()
}

func applyRlimits() {
	if v := os.Getenv("TI_MEM_MB"); v != "" {
		if mb, err := strconv.ParseUint(v, 10, 64); err == nil && mb > 0 {
			bytes := mb * 1024 * 1024
			_ = unix.Setrlimit(unix.RLIMIT_DATA, &unix.Rlimit{Cur: bytes, Max: bytes})
		}
	}
	if v := os.Getenv("TI_DISK_MB"); v != "" {
		if mb, err := strconv.ParseUint(v, 10, 64); err == nil && mb > 0 {
			bytes := mb * 1024 * 1024
			_ = unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: bytes, Max: bytes})
		}
	}
	_ = unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: 256, Max: 256})
}

func ExecLocked(boxDir string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("no command specified")
	}
	runtime.LockOSThread()

	if os.Getenv("TI_SYNC_FD") == "3" {
		syncF := os.NewFile(3, "ti-sync")
		buf := make([]byte, 1)
		_, _ = syncF.Read(buf)
		_ = syncF.Close()
	}

	_ = SetProcessName(config.ProcessName)
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	applyRlimits()

	if os.Getenv("TI_DROP_UID") == "65534" && os.Geteuid() == 0 {
		_ = unix.Setgroups([]int{})
		_ = unix.Setgid(65534)
		_ = unix.Setuid(65534)
	}

	if os.Getenv("TI_NO_NS") == "1" {
		_ = ApplyLandlock(boxDir)
		if err := os.Chdir(boxDir); err != nil {
			return fmt.Errorf("chdir %s: %w", boxDir, err)
		}
	} else if err := ApplyLandlock(boxDir); err != nil {
		if merr := ApplyMountIsolation(boxDir); merr != nil {
			return fmt.Errorf("filesystem isolation failed (landlock: %v; mountns: %v)", err, merr)
		}
	} else {
		if err := os.Chdir(boxDir); err != nil {
			return fmt.Errorf("chdir %s: %w", boxDir, err)
		}
	}
	if err := ApplySeccomp(); err != nil {
		return fmt.Errorf("apply seccomp: %w", err)
	}

	bin, err := exec.LookPath(args[0])
	if err != nil {
		return fmt.Errorf("lookup %s: %w", args[0], err)
	}
	return unix.Exec(bin, args, os.Environ())
}
