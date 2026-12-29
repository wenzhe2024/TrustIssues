package sandbox

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"

	"trustissues/internal/preflight"
)

func TestLandlockAndSeccompEscapeHelper(t *testing.T) {
	if os.Getenv("TI_ESCAPE_CHILD") != "1" {
		return
	}
	runtime.LockOSThread()
	boxDir := os.Getenv("TI_ESCAPE_BOX")
	secretFile := os.Getenv("TI_ESCAPE_SECRET")

	if err := ApplyLandlock(boxDir); err != nil {
		t.Fatalf("ApplyLandlock: %v", err)
	}
	if err := ApplySeccomp(); err != nil {
		t.Fatalf("ApplySeccomp: %v", err)
	}

	if err := os.WriteFile(filepath.Join(boxDir, "ok.txt"), []byte("inside"), 0o600); err != nil {
		t.Fatalf("write inside box failed: %v", err)
	}

	if _, err := os.ReadFile(secretFile); !errors.Is(err, unix.EACCES) {
		t.Fatalf("escape: reading outside secret returned %v, want EACCES", err)
	}

	if ln, err := net.Listen("tcp", "127.0.0.1:18080"); err == nil {
		_ = ln.Close()
		t.Fatalf("escape: TCP bind succeeded despite LANDLOCK_ACCESS_NET_BIND_TCP")
	}

	if fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP); err == nil {
		_ = unix.Close(fd)
		t.Fatalf("escape: SOCK_RAW succeeded despite seccomp")
	} else if !errors.Is(err, unix.EPERM) {
		t.Fatalf("SOCK_RAW returned %v, want EPERM", err)
	}

	if fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, 0); err == nil {
		_ = unix.Close(fd)
		t.Fatalf("escape: AF_PACKET succeeded despite seccomp")
	} else if !errors.Is(err, unix.EPERM) {
		t.Fatalf("AF_PACKET returned %v, want EPERM", err)
	}

	if err := unix.Mount("tmpfs", boxDir, "tmpfs", 0, ""); !errors.Is(err, unix.EPERM) {
		t.Fatalf("mount returned %v, want EPERM", err)
	}
}

func TestEscapeSuite(t *testing.T) {
	if _, _, err := preflight.CheckKernel(); err != nil {
		t.Fatalf("kernel check failed: %v", err)
	}
	if abi, err := preflight.CheckLandlock(); err != nil {
		t.Fatalf("landlock check failed (abi=%d): %v", abi, err)
	}

	root := t.TempDir()
	boxDir := filepath.Join(root, "box")
	if err := os.MkdirAll(boxDir, 0o755); err != nil {
		t.Fatalf("mkdir box: %v", err)
	}
	secretFile := filepath.Join(root, "pass.hash")
	if err := os.WriteFile(secretFile, []byte("secret-hash"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestLandlockAndSeccompEscapeHelper$", "-test.v")
	cmd.Env = append(os.Environ(),
		"TI_ESCAPE_CHILD=1",
		"TI_ESCAPE_BOX="+boxDir,
		"TI_ESCAPE_SECRET="+secretFile,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("escape child failed: %v\n%s", err, string(out))
	}
}
