package sandbox

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func ApplyMountIsolation(boxDir string) error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make root private: %w", err)
	}

	newRoot := filepath.Join(os.TempDir(), fmt.Sprintf("ti-root-%d", os.Getpid()))
	if err := os.MkdirAll(newRoot, 0o755); err != nil {
		return fmt.Errorf("mkdir newRoot: %w", err)
	}
	if err := unix.Mount("tmpfs", newRoot, "tmpfs", 0, "size=16m,mode=0755"); err != nil {
		return fmt.Errorf("mount tmpfs root: %w", err)
	}

	boxDst := filepath.Join(newRoot, "box")
	if err := os.MkdirAll(boxDst, 0o755); err != nil {
		return err
	}
	if err := unix.Mount(boxDir, boxDst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("bind mount box: %w", err)
	}

	roDirs := []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ssl", "/etc/ca-certificates"}
	for _, p := range roDirs {
		st, err := os.Lstat(p)
		if err != nil {
			continue
		}
		dst := filepath.Join(newRoot, p)
		if st.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(p); err == nil {
				_ = os.MkdirAll(filepath.Dir(dst), 0o755)
				_ = os.Symlink(target, dst)
			}
			continue
		}
		if !st.IsDir() {
			continue
		}
		if err := os.MkdirAll(dst, 0o755); err != nil {
			continue
		}
		if err := unix.Mount(p, dst, "", unix.MS_BIND|unix.MS_REC, ""); err == nil {
			_ = unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_REC, "")
		}
	}

	roFiles := []string{"/etc/ld.so.cache", "/etc/resolv.conf", "/etc/hosts", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf"}
	for _, p := range roFiles {
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			continue
		}
		dst := filepath.Join(newRoot, p)
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		if f, err := os.OpenFile(dst, os.O_CREATE|os.O_RDONLY, 0o444); err == nil {
			_ = f.Close()
			if err := unix.Mount(p, dst, "", unix.MS_BIND, ""); err == nil {
				_ = unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, "")
			}
		}
	}

	devFiles := []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"}
	for _, p := range devFiles {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		dst := filepath.Join(newRoot, p)
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		if f, err := os.OpenFile(dst, os.O_CREATE|os.O_RDONLY, 0o666); err == nil {
			_ = f.Close()
			_ = unix.Mount(p, dst, "", unix.MS_BIND, "")
		}
	}

	oldRoot := filepath.Join(newRoot, ".oldroot")
	if err := os.MkdirAll(oldRoot, 0o700); err != nil {
		return err
	}
	if err := unix.PivotRoot(newRoot, oldRoot); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := os.Chdir("/box"); err != nil {
		return fmt.Errorf("chdir /box: %w", err)
	}
	if err := unix.Unmount("/.oldroot", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("unmount oldroot: %w", err)
	}
	_ = os.Remove("/.oldroot")
	return nil
}
