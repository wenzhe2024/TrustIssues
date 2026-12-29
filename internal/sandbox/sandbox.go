package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"trustissues/internal/cgroup"
	"trustissues/internal/config"
	"trustissues/internal/gatekeeper"
	"trustissues/internal/preflight"
)

func SetProcessName(name string) error {
	b := append([]byte(name), 0)
	return unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&b[0])), 0, 0, 0)
}

func RunInBox(cfg *config.Config, args []string) error {
	if err := preflight.CheckHost(); err != nil {
		return fmt.Errorf("preflight failed (refusing to run): %w", err)
	}

	cgName := fmt.Sprintf("%s-%d", config.ProcessName, os.Getpid())
	cg, err := cgroup.Setup(cgName, cfg.MemoryMB, cfg.Cores)
	if err != nil {
		return fmt.Errorf("cgroup setup failed (refusing to run): %w", err)
	}
	defer cg.Cleanup()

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
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + cfg.BoxDir(),
		"TERM=" + os.Getenv("TERM"),
		"TI_SYNC_FD=3",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
	}

	if err := cmd.Start(); err != nil {
		_ = syncR.Close()
		_ = syncW.Close()
		return fmt.Errorf("start sandboxed child: %w", err)
	}
	_ = syncR.Close()

	if err := cg.AddPID(cmd.Process.Pid); err != nil {
		_ = syncW.Close()
		_ = cmd.Process.Kill()
		return fmt.Errorf("attach child to cgroup: %w", err)
	}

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

	return cmd.Wait()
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

	if err := os.Chdir(boxDir); err != nil {
		return fmt.Errorf("chdir %s: %w", boxDir, err)
	}
	if err := ApplyLandlock(boxDir); err != nil {
		return fmt.Errorf("apply landlock: %w", err)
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
