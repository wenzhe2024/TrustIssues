package sandbox

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	accessFSAll uint64 = unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM |
		unix.LANDLOCK_ACCESS_FS_REFER |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE |
		unix.LANDLOCK_ACCESS_FS_IOCTL_DEV

	accessFSReadExec uint64 = unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR

	accessFSReadFile uint64 = unix.LANDLOCK_ACCESS_FS_READ_FILE

	accessFSDevRW uint64 = unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE
)

type landlockRulesetAttr struct {
	HandledAccessFS  uint64
	HandledAccessNet uint64
	Scoped           uint64
}

type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFd      int32
}

func ApplyLandlock(boxDir string) error {
	attr := landlockRulesetAttr{
		HandledAccessFS:  accessFSAll,
		HandledAccessNet: unix.LANDLOCK_ACCESS_NET_BIND_TCP,
		Scoped:           unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL,
	}

	fd, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	rulesetFd := int(fd)
	defer unix.Close(rulesetFd)

	if err := addPathRule(rulesetFd, boxDir, accessFSAll); err != nil {
		return fmt.Errorf("landlock box rule %s: %w", boxDir, err)
	}
	if st, err := os.Stat("/var/lib/netbird"); err == nil && st.IsDir() {
		_ = addPathRule(rulesetFd, "/var/lib/netbird", accessFSAll)
	}

	roDirs := []string{
		"/usr",
		"/lib",
		"/lib64",
		"/bin",
		"/sbin",
		"/etc/ssl",
		"/etc/ca-certificates",
		"/etc/ld.so.conf.d",
		"/etc/fish",
	}
	for _, p := range roDirs {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			if err := addPathRule(rulesetFd, p, accessFSReadExec); err != nil {
				return fmt.Errorf("landlock ro dir %s: %w", p, err)
			}
		}
	}

	roFiles := []string{
		"/etc/ld.so.cache",
		"/etc/ld.so.conf",
		"/etc/resolv.conf",
		"/etc/hosts",
		"/etc/nsswitch.conf",
		"/etc/passwd",
		"/etc/group",
		"/etc/locale.conf",
		"/etc/default/locale",
	}
	for _, p := range roFiles {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			if err := addPathRule(rulesetFd, p, accessFSReadFile); err != nil {
				return fmt.Errorf("landlock ro file %s: %w", p, err)
			}
		}
	}

	devFiles := []string{
		"/dev/null",
		"/dev/zero",
		"/dev/urandom",
		"/dev/random",
		"/dev/ptmx",
		"/dev/tty",
	}
	for _, p := range devFiles {
		if _, err := os.Stat(p); err == nil {
			if err := addPathRule(rulesetFd, p, accessFSDevRW|unix.LANDLOCK_ACCESS_FS_IOCTL_DEV); err != nil {
				return fmt.Errorf("landlock dev %s: %w", p, err)
			}
		}
	}
	if st, err := os.Stat("/dev/pts"); err == nil && st.IsDir() {
		_ = addPathRule(rulesetFd, "/dev/pts", accessFSDevRW|unix.LANDLOCK_ACCESS_FS_READ_DIR|unix.LANDLOCK_ACCESS_FS_IOCTL_DEV)
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl NO_NEW_PRIVS: %w", err)
	}

	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFd), 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

func addPathRule(rulesetFd int, path string, access uint64) error {
	pfd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pfd)

	rule := landlockPathBeneathAttr{
		AllowedAccess: access,
		ParentFd:      int32(pfd),
	}
	_, _, errno := unix.Syscall6(
		unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(rulesetFd),
		unix.LANDLOCK_RULE_PATH_BENEATH,
		uintptr(unsafe.Pointer(&rule)),
		0,
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
