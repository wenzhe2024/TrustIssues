# TrustIssues (ti) — Project Log

Always update this file whenever there is a breakthrough or at the end of each unit of work to record what was last done and what comes next.

## Current Status
- Milestone 1 complete and committed.
- All 3 static Go binaries (`ti`, `ti-gatekeeper`, `ti-quota-helper`) build cleanly with `CGO_ENABLED=0`.
- Host unit tests and kernel escape tests (Landlock ABI 6 FS isolation, TCP listen/bind denial, seccomp `SOCK_RAW`, `AF_PACKET`, `mount`, Argon2id pass verification/zeroing, CIDR private-range blocking + audit logging, disk quota shrink-floor validation) all pass.
- Verified fail-closed cgroups v2 refusal inside a plain `debian:13` container via `podman`.

## Log
- **2026-12-29**:
  - Initialized Go 1.27 module (`trustissues`) with `golang.org/x/sys/unix` and `golang.org/x/crypto/argon2`.
  - Implemented `config`, `audit`, `auth` (Argon2id + no-echo `/dev/tty` + memory zeroing), `preflight`, `cgroup` (cgroups v2 fail-closed), `quota` (`quotactl` project quotas + shrink floor), `sandbox` (Landlock ABI 6 + seccomp-BPF + namespaces + `init-8` process name), `gatekeeper` (CIDR filter + `pasta` wrapper), `tui` (3-slider raw-mode TUI), `cmd/ti`, `cmd/ti-gatekeeper`, `cmd/ti-quota-helper`, `scripts/install.sh` (Debian 13 installer + Netbird/SSH/nftables/unattended-upgrades hardening), and `README.md`.
  - Breakthrough: Go's multi-threaded runtime requires `runtime.LockOSThread()` before `landlock_restrict_self` + `seccomp` + `unix.Exec` so the restrictions stay on the executing OS thread. Added `SYS_LISTEN`, `SYS_ACCEPT`, and `SYS_ACCEPT4` to seccomp alongside Landlock `LANDLOCK_ACCESS_NET_BIND_TCP` for defense-in-depth against incoming connections.
  - Installed `podman` and `passt` on the Void Linux host and verified `ti` inside `docker.io/library/debian:13`.
