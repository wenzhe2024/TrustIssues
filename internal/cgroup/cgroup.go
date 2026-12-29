package cgroup

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const cgroupRoot = "/sys/fs/cgroup"

type BoxCgroup struct {
	Dir string
}

func FindDelegatedDir() (string, error) {
	if _, err := os.Stat(filepath.Join(cgroupRoot, "cgroup.controllers")); err != nil {
		return "", fmt.Errorf("cgroups v2 unified hierarchy not mounted at %s: %w", cgroupRoot, err)
	}

	f, err := os.Open("/proc/self/cgroup")
	if err != nil {
		return "", fmt.Errorf("read /proc/self/cgroup: %w", err)
	}
	defer f.Close()

	var rel string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "0::") {
			rel = strings.TrimPrefix(line, "0::")
			break
		}
	}
	if rel == "" {
		return "", errors.New("cgroups v2 entry not found in /proc/self/cgroup")
	}

	dir := filepath.Join(cgroupRoot, filepath.Clean(rel))
	ctrlBytes, err := os.ReadFile(filepath.Join(dir, "cgroup.controllers"))
	if err != nil {
		return "", fmt.Errorf("cgroups v2 controllers unreadable at %s: %w", dir, err)
	}
	ctrls := strings.Fields(string(ctrlBytes))
	hasMem, hasCPU := false, false
	for _, c := range ctrls {
		if c == "memory" {
			hasMem = true
		}
		if c == "cpu" {
			hasCPU = true
		}
	}
	if !hasMem || !hasCPU {
		return "", fmt.Errorf("cgroups v2 at %s missing required controllers (need memory and cpu, have %q)", dir, strings.TrimSpace(string(ctrlBytes)))
	}

	probe := filepath.Join(dir, fmt.Sprintf(".ti-probe-%d", os.Getpid()))
	if err := os.Mkdir(probe, 0o755); err != nil {
		return "", fmt.Errorf("cgroups v2 not delegated/writable at %s (refusing to run without resource enforcement): %w", dir, err)
	}
	_ = os.Remove(probe)
	return dir, nil
}

func Setup(name string, memoryMB, cores uint64) (*BoxCgroup, error) {
	selfDir, err := FindDelegatedDir()
	if err != nil {
		return nil, err
	}
	parent, err := resolveParentWithControllers(selfDir)
	if err != nil {
		return nil, err
	}

	dir := filepath.Join(parent, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create cgroup %s: %w", dir, err)
	}

	memBytes := memoryMB * 1024 * 1024
	if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte(strconv.FormatUint(memBytes, 10)), 0o644); err != nil {
		_ = os.Remove(dir)
		return nil, fmt.Errorf("set memory.max: %w", err)
	}

	cpuQuota := cores * 100000
	if err := os.WriteFile(filepath.Join(dir, "cpu.max"), []byte(fmt.Sprintf("%d 100000", cpuQuota)), 0o644); err != nil {
		_ = os.Remove(dir)
		return nil, fmt.Errorf("set cpu.max: %w", err)
	}

	return &BoxCgroup{Dir: dir}, nil
}

func hasSubtreeControllers(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "cgroup.subtree_control"))
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "memory") && strings.Contains(s, "cpu")
}

func resolveParentWithControllers(selfDir string) (string, error) {
	if hasSubtreeControllers(selfDir) {
		return selfDir, nil
	}
	if err := os.WriteFile(filepath.Join(selfDir, "cgroup.subtree_control"), []byte("+memory +cpu"), 0o644); err == nil {
		return selfDir, nil
	}
	up := filepath.Dir(selfDir)
	if strings.HasPrefix(up, cgroupRoot) && up != selfDir && hasSubtreeControllers(up) {
		return up, nil
	}
	return "", fmt.Errorf("cannot enable memory/cpu subtree_control in %s or parent %s", selfDir, up)
}

func (b *BoxCgroup) AddPID(pid int) error {
	return os.WriteFile(filepath.Join(b.Dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644)
}

func (b *BoxCgroup) Cleanup() {
	if b != nil && b.Dir != "" {
		_ = os.Remove(b.Dir)
	}
}
