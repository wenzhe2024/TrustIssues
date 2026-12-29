package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultHome        = "/opt/init-8"
	ProcessName        = "init-8"
	DefaultProjectID   = 8008
	NetbirdURL         = "https://vpn.arthurus36.cloud/"
	NetbirdSocketPath  = "/var/run/netbird.sock"
)

type Config struct {
	Home        string
	MemoryMB    uint64
	Cores       uint64
	DiskMB      uint64
	ProjectID   uint32
}

func HomeDir() string {
	if v := os.Getenv("TI_HOME"); v != "" {
		return v
	}
	return DefaultHome
}

func (c *Config) BinDir() string     { return filepath.Join(c.Home, "bin") }
func (c *Config) EtcDir() string     { return filepath.Join(c.Home, "etc") }
func (c *Config) LogsDir() string    { return filepath.Join(c.Home, "logs") }
func (c *Config) BoxDir() string     { return filepath.Join(c.Home, "box") }
func (c *Config) ConfigPath() string { return filepath.Join(c.EtcDir(), "config") }
func (c *Config) HashPath() string   { return filepath.Join(c.EtcDir(), "pass.hash") }
func (c *Config) VaultPath() string  { return filepath.Join(c.EtcDir(), "box.vault") }
func (c *Config) AuditPath() string  { return filepath.Join(c.LogsDir(), "audit.log") }

func Default(home string) *Config {
	if home == "" {
		home = HomeDir()
	}
	return &Config{
		Home:      home,
		MemoryMB:  1024,
		Cores:     1,
		DiskMB:    2048,
		ProjectID: DefaultProjectID,
	}
}

func Load(home string) (*Config, error) {
	cfg := Default(home)
	f, err := os.Open(cfg.ConfigPath())
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid config line: %q", line)
		}
		switch strings.TrimSpace(k) {
		case "memory_mb":
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid memory_mb: %w", err)
			}
			cfg.MemoryMB = n
		case "cores":
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid cores: %w", err)
			}
			cfg.Cores = n
		case "disk_mb":
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid disk_mb: %w", err)
			}
			cfg.DiskMB = n
		case "project_id":
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid project_id: %w", err)
			}
			cfg.ProjectID = uint32(n)
		default:
			return nil, fmt.Errorf("unknown config key: %q", k)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if cfg.MemoryMB == 0 || cfg.Cores == 0 || cfg.DiskMB == 0 {
		return nil, errors.New("config values must be greater than zero")
	}
	return cfg, nil
}

func (c *Config) Save() error {
	if err := os.MkdirAll(c.EtcDir(), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(c.LogsDir(), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(c.BoxDir(), 0o755); err != nil {
		return err
	}
	data := fmt.Sprintf("memory_mb=%d\ncores=%d\ndisk_mb=%d\nproject_id=%d\n",
		c.MemoryMB, c.Cores, c.DiskMB, c.ProjectID)
	tmp := c.ConfigPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(data), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.ConfigPath())
}
