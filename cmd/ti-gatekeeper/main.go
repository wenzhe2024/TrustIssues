package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"

	"trustissues/internal/audit"
	"trustissues/internal/config"
	"trustissues/internal/gatekeeper"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "usage: ti-gatekeeper <attach <pid> | check <ip>>\n")
		os.Exit(2)
	}
	cfg := config.Default("")
	log := audit.New(cfg.AuditPath())

	switch os.Args[1] {
	case "attach":
		pid, err := strconv.Atoi(os.Args[2])
		if err != nil || pid <= 0 {
			fmt.Fprintf(os.Stderr, "invalid pid: %s\n", os.Args[2])
			os.Exit(2)
		}
		cmd, err := gatekeeper.AttachPasta(pid)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gatekeeper attach failed: %v\n", err)
			os.Exit(1)
		}
		if err := cmd.Wait(); err != nil {
			fmt.Fprintf(os.Stderr, "pasta exited: %v\n", err)
			os.Exit(1)
		}
	case "check":
		addr, err := netip.ParseAddr(os.Args[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid ip: %v\n", err)
			os.Exit(2)
		}
		f := gatekeeper.NewFilter(log)
		if blocked, reason := f.CheckAddr(addr); blocked {
			_ = log.Log("NET_BLOCK", fmt.Sprintf("dst=%s reason=%s", addr, reason))
			fmt.Fprintf(os.Stderr, "blocked: %s (%s)\n", addr, reason)
			os.Exit(1)
		}
		fmt.Printf("allowed: %s\n", addr)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(2)
	}
}
