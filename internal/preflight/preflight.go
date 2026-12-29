package preflight

import (
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"trustissues/internal/cgroup"
)

const (
	MinKernelMajor  = 6
	MinKernelMinor  = 12
	MinLandlockABI  = 6
)

func CheckKernel() (int, int, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return 0, 0, fmt.Errorf("uname failed: %w", err)
	}
	rel := unix.ByteSliceToString(uts.Release[:])
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("unrecognized kernel release %q", rel)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, fmt.Errorf("parse kernel major %q: %w", rel, err)
	}
	minorStr := parts[1]
	for i := 0; i < len(minorStr); i++ {
		if minorStr[i] < '0' || minorStr[i] > '9' {
			minorStr = minorStr[:i]
			break
		}
	}
	minor, err := strconv.Atoi(minorStr)
	if err != nil {
		return 0, 0, fmt.Errorf("parse kernel minor %q: %w", rel, err)
	}
	if major < MinKernelMajor || (major == MinKernelMajor && minor < MinKernelMinor) {
		return major, minor, fmt.Errorf("kernel %d.%d is below required %d.%d", major, minor, MinKernelMajor, MinKernelMinor)
	}
	return major, minor, nil
}

func CheckLandlock() (int, error) {
	abi, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		0,
		0,
		unix.LANDLOCK_CREATE_RULESET_VERSION,
	)
	if errno != 0 {
		return 0, fmt.Errorf("landlock unavailable: %w", errno)
	}
	if int(abi) < MinLandlockABI {
		return int(abi), fmt.Errorf("landlock ABI %d is below required %d", int(abi), MinLandlockABI)
	}
	return int(abi), nil
}

func CheckHost() error {
	if _, _, err := CheckKernel(); err != nil {
		return err
	}
	if _, err := CheckLandlock(); err != nil {
		return err
	}
	return nil
}

func HasDelegatedCgroups() bool {
	_, err := cgroup.FindDelegatedDir()
	return err == nil
}
