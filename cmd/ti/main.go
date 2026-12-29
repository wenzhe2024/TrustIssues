package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"trustissues/internal/audit"
	"trustissues/internal/auth"
	"trustissues/internal/config"
	"trustissues/internal/preflight"
	"trustissues/internal/quota"
	"trustissues/internal/sandbox"
	"trustissues/internal/tui"
	"trustissues/internal/vault"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "__exec":
		if len(os.Args) < 4 {
			os.Exit(2)
		}
		if err := sandbox.ExecLocked(os.Args[2], os.Args[3:]); err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
	case "run":
		args := os.Args[2:]
		supervise := false
		if len(args) > 0 && args[0] == "--supervise" {
			supervise = true
			args = args[1:]
		}
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		cfg, err := config.Load("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		if supervise {
			svcDir := filepath.Join(cfg.BoxDir(), "services")
			if err := os.MkdirAll(svcDir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "ti: %v\n", err)
				os.Exit(1)
			}
			args = []string{"s6-svscan", svcDir}
		}
		if len(args) == 0 {
			fmt.Fprintln(os.Stderr, "usage: ti run [--supervise | -- <command> [args...]]")
			os.Exit(2)
		}
		if err := sandbox.RunInBox(cfg, args); err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
	case "enter":
		cfg, err := config.Load("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		log := audit.New(cfg.AuditPath())
		pass, err := auth.PromptAndVerifyKeep(cfg.HashPath(), log)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		defer clear(pass)
		if err := vault.Unseal(cfg.VaultPath(), cfg.BoxDir(), pass); err != nil {
			fmt.Fprintf(os.Stderr, "ti: unseal vault: %v\n", err)
			os.Exit(1)
		}
		shell := "/bin/sh"
		if fish, err := exec.LookPath("fish"); err == nil {
			shell = fish
		}
		runErr := sandbox.RunInBox(cfg, []string{shell})
		if err := vault.Seal(cfg.BoxDir(), cfg.VaultPath(), pass); err != nil {
			fmt.Fprintf(os.Stderr, "ti: seal vault: %v\n", err)
			os.Exit(1)
		}
		if runErr != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", runErr)
			os.Exit(1)
		}
	case "delete":
		cfg, err := config.Load("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		log := audit.New(cfg.AuditPath())
		if err := auth.PromptAndVerify(cfg.HashPath(), log); err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: open /dev/tty: %v\n", err)
			os.Exit(1)
		}
		_, _ = fmt.Fprint(tty, "Delete TrustIssues and all box data? [y/N]: ")
		ans, _ := bufio.NewReader(tty).ReadString('\n')
		_ = tty.Close()
		ans = strings.TrimSpace(ans)
		if ans != "y" && ans != "Y" {
			fmt.Println("Cancelled.")
			return
		}
		_ = os.Remove("/usr/local/bin/ti")
		if err := os.RemoveAll(cfg.Home); err != nil {
			fmt.Fprintf(os.Stderr, "ti: delete %s: %v\n", cfg.Home, err)
			os.Exit(1)
		}
		fmt.Println("Deleted.")
	case "configure":
		cfg, err := config.Load("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		log := audit.New(cfg.AuditPath())
		if err := auth.PromptAndVerify(cfg.HashPath(), log); err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		hasQuota := quota.CheckSupport(cfg.BoxDir()) == nil
		var usedBytes uint64
		if hasQuota {
			usedBytes, err = quota.CurrentUsageBytes(cfg.BoxDir(), cfg.ProjectID)
		} else {
			usedBytes, err = quota.DirUsageBytes(cfg.BoxDir())
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: cannot read current disk usage (refusing to configure): %v\n", err)
			os.Exit(1)
		}
		minDiskMB := (usedBytes + 1024*1024 - 1) / (1024 * 1024)
		bounds, err := tui.HostBounds(cfg.BoxDir(), minDiskMB)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		lim, err := tui.RunSliders(tui.Limits{
			MemoryMB: cfg.MemoryMB,
			Cores:    cfg.Cores,
			DiskMB:   cfg.DiskMB,
		}, bounds)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		if hasQuota {
			helper := filepath.Join(cfg.BinDir(), "ti-quota-helper")
			cmd := exec.Command(helper, cfg.BoxDir(), strconv.FormatUint(uint64(cfg.ProjectID), 10), strconv.FormatUint(lim.DiskMB, 10))
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				fmt.Fprintf(os.Stderr, "ti: failed to apply disk quota: %v\n", err)
				os.Exit(1)
			}
		}
		cfg.MemoryMB = lim.MemoryMB
		cfg.Cores = lim.Cores
		cfg.DiskMB = lim.DiskMB
		if err := cfg.Save(); err != nil {
			fmt.Fprintf(os.Stderr, "ti: save config: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Updated limits: MEMORY=%dMB CORES=%d DISK=%dMB\n", cfg.MemoryMB, cfg.Cores, cfg.DiskMB)
	case "init":
		cfg := config.Default("")
		if err := os.MkdirAll(cfg.BoxDir(), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		if len(os.Args) < 3 || os.Args[2] != "--non-interactive" {
			bounds, err := tui.HostBounds(cfg.BoxDir(), 64)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ti: %v\n", err)
				os.Exit(1)
			}
			lim, err := tui.RunSliders(tui.Limits{
				MemoryMB: cfg.MemoryMB,
				Cores:    cfg.Cores,
				DiskMB:   cfg.DiskMB,
			}, bounds)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ti: %v\n", err)
				os.Exit(1)
			}
			cfg.MemoryMB = lim.MemoryMB
			cfg.Cores = lim.Cores
			cfg.DiskMB = lim.DiskMB
		}
		if err := cfg.Save(); err != nil {
			fmt.Fprintf(os.Stderr, "ti: %v\n", err)
			os.Exit(1)
		}
		pass, err := auth.GeneratePass()
		if err != nil {
			fmt.Fprintf(os.Stderr, "ti: generate access pass: %v\n", err)
			os.Exit(1)
		}
		hash, err := auth.HashPass(pass)
		if err != nil {
			clear(pass)
			fmt.Fprintf(os.Stderr, "ti: hash access pass: %v\n", err)
			os.Exit(1)
		}
		if err := auth.StoreHash(cfg.HashPath(), hash); err != nil {
			clear(pass)
			fmt.Fprintf(os.Stderr, "ti: store access pass hash: %v\n", err)
			os.Exit(1)
		}
		if err := vault.Seal(cfg.BoxDir(), cfg.VaultPath(), pass); err != nil {
			clear(pass)
			fmt.Fprintf(os.Stderr, "ti: seal initial vault: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\x1b[38;2;82;78;73m╭──────────────────────────────────────────╮\x1b[0m\n")
		fmt.Printf("\x1b[38;2;82;78;73m│\x1b[0m \x1b[1m\x1b[38;2;244;104;58mAccess Pass\x1b[0m  \x1b[38;2;154;149;142mShown once. No recovery.\x1b[0m    \x1b[38;2;82;78;73m│\x1b[0m\n")
		fmt.Printf("\x1b[38;2;82;78;73m│\x1b[0m \x1b[1m\x1b[38;2;247;245;242m%-40s\x1b[0m \x1b[38;2;82;78;73m│\x1b[0m\n", string(pass))
		fmt.Printf("\x1b[38;2;82;78;73m╰──────────────────────────────────────────╯\x1b[0m\n")
		clear(pass)
	case "preflight":
		if err := preflight.CheckHost(); err != nil {
			fmt.Fprintf(os.Stderr, "preflight failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("preflight ok")
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ti <run -- <cmd> | enter | configure | delete | init | preflight>")
}
