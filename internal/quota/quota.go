package quota

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	prjQuota     = 2
	qGetQuota    = 0x800007
	qSetQuota    = 0x800008
	qGetInfo     = 0x800005
	qifBLimits   = 1 << 0
)

type dqblk struct {
	BHardLimit uint64
	BSoftLimit uint64
	CurSpace   uint64
	IHardLimit uint64
	ISoftLimit uint64
	CurInodes  uint64
	BTime      uint64
	ITime      uint64
	Valid      uint32
	_          uint32
}

type dqinfo struct {
	BGrace uint64
	IGrace uint64
	Flags  uint32
	Valid  uint32
}

func qcmd(cmd, qtype int) uintptr {
	return uintptr((cmd << 8) | (qtype & 0xff))
}

func ResolveBlockDevice(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	var st unix.Stat_t
	if err := unix.Stat(abs, &st); err != nil {
		return "", err
	}
	wantMajor := unix.Major(st.Dev)
	wantMinor := unix.Minor(st.Dev)

	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		majMin := strings.SplitN(fields[2], ":", 2)
		if len(majMin) != 2 {
			continue
		}
		maj, err1 := strconv.ParseUint(majMin[0], 10, 32)
		min, err2 := strconv.ParseUint(majMin[1], 10, 32)
		if err1 != nil || err2 != nil || uint32(maj) != wantMajor || uint32(min) != wantMinor {
			continue
		}
		for i, tok := range fields {
			if tok == "-" && i+2 < len(fields) {
				return fields[i+2], nil
			}
		}
	}
	return "", fmt.Errorf("block device not found for %s", abs)
}

func CheckSupport(dir string) error {
	dev, err := ResolveBlockDevice(dir)
	if err != nil {
		return err
	}
	devPtr, err := unix.BytePtrFromString(dev)
	if err != nil {
		return err
	}
	var info dqinfo
	_, _, errno := unix.Syscall6(
		unix.SYS_QUOTACTL,
		qcmd(qGetInfo, prjQuota),
		uintptr(unsafe.Pointer(devPtr)),
		0,
		uintptr(unsafe.Pointer(&info)),
		0,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("project quotas not active on %s (%s): %w", dir, dev, errno)
	}
	return nil
}

func CurrentUsageBytes(dir string, projectID uint32) (uint64, error) {
	dev, err := ResolveBlockDevice(dir)
	if err != nil {
		return 0, err
	}
	devPtr, err := unix.BytePtrFromString(dev)
	if err != nil {
		return 0, err
	}
	var dq dqblk
	_, _, errno := unix.Syscall6(
		unix.SYS_QUOTACTL,
		qcmd(qGetQuota, prjQuota),
		uintptr(unsafe.Pointer(devPtr)),
		uintptr(projectID),
		uintptr(unsafe.Pointer(&dq)),
		0,
		0,
	)
	if errno != 0 {
		return 0, fmt.Errorf("quotactl Q_GETQUOTA on %s (project %d): %w", dev, projectID, errno)
	}
	return dq.CurSpace, nil
}

func DirUsageBytes(dir string) (uint64, error) {
	var total uint64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > 0 {
			total += uint64(info.Size())
		}
		return nil
	})
	return total, err
}

func ValidateShrink(currentBytes, requestedMB uint64) error {
	requestedBytes := requestedMB * 1024 * 1024
	if requestedBytes < currentBytes {
		usedMB := (currentBytes + 1024*1024 - 1) / (1024 * 1024)
		return fmt.Errorf("cannot shrink disk to %d MB: box currently uses %d MB", requestedMB, usedMB)
	}
	return nil
}

func SetProjectQuota(dir string, projectID uint32, limitMB uint64) error {
	if limitMB == 0 {
		return errors.New("disk limit must be greater than zero")
	}
	cur, err := CurrentUsageBytes(dir, projectID)
	if err != nil {
		return err
	}
	if err := ValidateShrink(cur, limitMB); err != nil {
		return err
	}
	dev, err := ResolveBlockDevice(dir)
	if err != nil {
		return err
	}
	devPtr, err := unix.BytePtrFromString(dev)
	if err != nil {
		return err
	}
	blocks := limitMB * 1024
	dq := dqblk{
		BHardLimit: blocks,
		BSoftLimit: blocks,
		Valid:      qifBLimits,
	}
	_, _, errno := unix.Syscall6(
		unix.SYS_QUOTACTL,
		qcmd(qSetQuota, prjQuota),
		uintptr(unsafe.Pointer(devPtr)),
		uintptr(projectID),
		uintptr(unsafe.Pointer(&dq)),
		0,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("quotactl Q_SETQUOTA on %s (project %d): %w", dev, projectID, errno)
	}
	return nil
}
