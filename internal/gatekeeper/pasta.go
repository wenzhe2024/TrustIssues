package gatekeeper

import (
	"fmt"
	"os/exec"
	"strconv"
)

func AttachPasta(pid int) (*exec.Cmd, error) {
	pastaPath, err := exec.LookPath("pasta")
	if err != nil {
		return nil, fmt.Errorf("pasta not found in PATH: %w", err)
	}
	cmd := exec.Command(
		pastaPath,
		"--config-net",
		"--no-map-gw",
		"--tcp-ports", "none",
		"--udp-ports", "none",
		strconv.Itoa(pid),
	)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start pasta: %w", err)
	}
	return cmd, nil
}
