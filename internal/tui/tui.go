package tui

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type Limits struct {
	MemoryMB uint64
	Cores    uint64
	DiskMB   uint64
}

type Bounds struct {
	MaxMemoryMB uint64
	MaxCores    uint64
	MinDiskMB   uint64
	MaxDiskMB   uint64
}

func HostBounds(diskPath string, minDiskMB uint64) (Bounds, error) {
	memMB, err := hostMemoryMB()
	if err != nil {
		return Bounds{}, err
	}
	cores := uint64(runtime.NumCPU())
	if cores == 0 {
		cores = 1
	}
	var st unix.Statfs_t
	if err := unix.Statfs(diskPath, &st); err != nil {
		return Bounds{}, fmt.Errorf("statfs %s: %w", diskPath, err)
	}
	freeMB := (st.Bavail * uint64(st.Bsize)) / (1024 * 1024)
	maxDiskMB := freeMB + minDiskMB
	if maxDiskMB < 64 {
		maxDiskMB = 64
	}
	if minDiskMB < 64 {
		minDiskMB = 64
	}
	return Bounds{
		MaxMemoryMB: memMB,
		MaxCores:    cores,
		MinDiskMB:   minDiskMB,
		MaxDiskMB:   maxDiskMB,
	}, nil
}

func hostMemoryMB() (uint64, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseUint(fields[1], 10, 64)
				if err == nil {
					return kb / 1024, nil
				}
			}
		}
	}
	return 0, errors.New("MemTotal not found in /proc/meminfo")
}

type slider struct {
	label string
	unit  string
	min   uint64
	max   uint64
	step  uint64
	val   uint64
}

func RunSliders(initial Limits, bounds Bounds) (Limits, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return Limits{}, fmt.Errorf("open /dev/tty: %w", err)
	}
	defer tty.Close()

	fd := int(tty.Fd())
	orig, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return Limits{}, fmt.Errorf("get termios: %w", err)
	}
	raw := *orig
	raw.Lflag &^= unix.ECHO | unix.ICANON | unix.ISIG
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return Limits{}, fmt.Errorf("set raw termios: %w", err)
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, orig)
		_, _ = fmt.Fprint(tty, "\x1b[?25h\n")
	}()

	sliders := []slider{
		{label: "MEMORY", unit: "MB", min: 64, max: bounds.MaxMemoryMB, step: 64, val: clamp(initial.MemoryMB, 64, bounds.MaxMemoryMB)},
		{label: "CORES ", unit: "", min: 1, max: bounds.MaxCores, step: 1, val: clamp(initial.Cores, 1, bounds.MaxCores)},
		{label: "DISK  ", unit: "MB", min: bounds.MinDiskMB, max: bounds.MaxDiskMB, step: 128, val: clamp(initial.DiskMB, bounds.MinDiskMB, bounds.MaxDiskMB)},
	}

	sel := 0
	typed := ""
	_, _ = fmt.Fprint(tty, "\x1b[?25l")
	render(tty, sliders, sel, typed)

	buf := make([]byte, 8)
	for {
		n, err := tty.Read(buf)
		if err != nil || n == 0 {
			return Limits{}, errors.New("aborted")
		}
		b := buf[:n]
		if n >= 3 && b[0] == 27 && b[1] == '[' {
			applyTyped(&sliders[sel], &typed)
			switch b[2] {
			case 'A':
				if sel > 0 {
					sel--
				}
			case 'B':
				if sel < len(sliders)-1 {
					sel++
				}
			case 'C':
				s := &sliders[sel]
				if s.val+s.step <= s.max {
					s.val += s.step
				} else {
					s.val = s.max
				}
			case 'D':
				s := &sliders[sel]
				if s.val >= s.min+s.step {
					s.val -= s.step
				} else {
					s.val = s.min
				}
			}
		} else {
			for _, ch := range b {
				switch {
				case ch == '\r' || ch == '\n':
					applyTyped(&sliders[sel], &typed)
					return Limits{
						MemoryMB: sliders[0].val,
						Cores:    sliders[1].val,
						DiskMB:   sliders[2].val,
					}, nil
				case ch == 3 || ch == 'q':
					return Limits{}, errors.New("cancelled by user")
				case ch >= '0' && ch <= '9':
					typed += string(ch)
				case ch == 127 || ch == 8:
					if len(typed) > 0 {
						typed = typed[:len(typed)-1]
					}
				}
			}
		}
		render(tty, sliders, sel, typed)
	}
}

func applyTyped(s *slider, typed *string) {
	if *typed == "" {
		return
	}
	if v, err := strconv.ParseUint(*typed, 10, 64); err == nil {
		s.val = clamp(v, s.min, s.max)
	}
	*typed = ""
}

func clamp(v, lo, hi uint64) uint64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiOrange = "\x1b[38;2;244;104;58m"
	ansiFg     = "\x1b[38;2;247;245;242m"
	ansiMuted  = "\x1b[38;2;154;149;142m"
	ansiFaint  = "\x1b[38;2;82;78;73m"
)

func render(tty *os.File, sliders []slider, sel int, typed string) {
	const inner = 66
	var sb strings.Builder
	sb.WriteString("\x1b[2J\x1b[H")
	sb.WriteString(ansiFaint + "╭" + strings.Repeat("─", inner) + "╮" + ansiReset + "\r\n")
	headerPlain := " TrustIssues  Resource Limits"
	sb.WriteString(ansiFaint + "│" + ansiReset + " " + ansiBold + ansiOrange + "TrustIssues" + ansiReset + "  " + ansiMuted + "Resource Limits" + ansiReset + strings.Repeat(" ", inner-len(headerPlain)) + ansiFaint + "│" + ansiReset + "\r\n")
	sb.WriteString(ansiFaint + "├" + strings.Repeat("─", inner) + "┤" + ansiReset + "\r\n")
	sb.WriteString(ansiFaint + "│" + strings.Repeat(" ", inner) + "│" + ansiReset + "\r\n")

	for i, s := range sliders {
		active := i == sel
		width := 26
		filled := 0
		if s.max > s.min {
			filled = int(((s.val - s.min) * uint64(width)) / (s.max - s.min))
		}
		if filled > width {
			filled = width
		}

		var bar string
		if active {
			bar = ansiOrange + strings.Repeat("━", filled) + "●" + ansiFaint + strings.Repeat("─", width-filled) + ansiReset
		} else {
			bar = ansiMuted + strings.Repeat("━", filled) + "●" + ansiFaint + strings.Repeat("─", width-filled) + ansiReset
		}

		valStr := fmt.Sprintf("%d%s", s.val, s.unit)
		if active && typed != "" {
			valStr = typed + s.unit + "_"
		}
		maxStr := fmt.Sprintf("/ %d%s", s.max, s.unit)

		cursor := "  "
		labelCol := ansiMuted
		valCol := ansiMuted
		if active {
			cursor = ansiOrange + "▸ " + ansiReset
			labelCol = ansiBold + ansiFg
			valCol = ansiBold + ansiOrange
		}

		valColWidth := 8
		if len(valStr) > valColWidth {
			valColWidth = len(valStr)
		}
		valPadded := valStr + strings.Repeat(" ", valColWidth-len(valStr))

		visibleLen := 1 + 2 + len(s.label) + 2 + (width + 1) + 2 + len(valPadded) + 1 + len(maxStr)
		pad := inner - visibleLen
		if pad < 1 {
			pad = 1
		}

		sb.WriteString(ansiFaint + "│" + ansiReset + " " + cursor + labelCol + s.label + ansiReset + "  " + bar + "  " + valCol + valPadded + ansiReset + " " + ansiFaint + maxStr + ansiReset + strings.Repeat(" ", pad) + ansiFaint + "│" + ansiReset + "\r\n")
	}

	sb.WriteString(ansiFaint + "│" + strings.Repeat(" ", inner) + "│" + ansiReset + "\r\n")
	sb.WriteString(ansiFaint + "├" + strings.Repeat("─", inner) + "┤" + ansiReset + "\r\n")
	footer := " ↑↓ SELECT   ←→ ADJUST   0-9 EXACT   ENTER CONFIRM   Q QUIT"
	footerRunes := len([]rune(footer))
	sb.WriteString(ansiFaint + "│" + ansiMuted + footer + strings.Repeat(" ", inner-footerRunes) + ansiFaint + "│" + ansiReset + "\r\n")
	sb.WriteString(ansiFaint + "╰" + strings.Repeat("─", inner) + "╯" + ansiReset + "\r\n")
	_, _ = fmt.Fprint(tty, sb.String())
}
