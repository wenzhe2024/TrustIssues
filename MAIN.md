# TrustIssues (ti) — Project Log

Always update this file whenever there is a breakthrough or at the end of each unit of work to record what was last done and what comes next.

## Current Status
- All automated milestones (1–6) complete, verified with real output, and committed.
- **Only remaining human-in-the-loop step**: running `scripts/install.sh` on a live Debian 13 host to click through and approve the Netbird peer enrollment link (`https://vpn.arthurus36.cloud/`).

## Log
- **2026-12-29 (Milestone 1)**:
  - Initialized Go 1.27 module (`trustissues`) with `golang.org/x/sys/unix` and `golang.org/x/crypto/argon2`.
  - Built 3 static `CGO_ENABLED=0` binaries (`ti`, `ti-gatekeeper`, `ti-quota-helper`), Landlock ABI 6 + seccomp-BPF + namespaces, Argon2id one-time access pass, cgroups v2, `quotactl` project quotas, 3-slider TUI, `scripts/install.sh`, and `README.md`.
  - Breakthrough: `runtime.LockOSThread()` is required before `landlock_restrict_self` + `seccomp` + `unix.Exec` in Go; added `SYS_LISTEN`, `SYS_ACCEPT`, `SYS_ACCEPT4` to seccomp for defense-in-depth against incoming connections.
- **2026-12-29 (Milestones 2–6)**:
  - Wired `pasta` (`--config-net --no-map-gw --tcp-ports none --udp-ports none`) with a parent/child sync pipe into `sandbox.RunInBox`, and added `ti run --supervise` (`s6-svscan`).
  - Breakthrough: In cgroups v2, when the calling shell shares a cgroup with `ti`, enabling `cgroup.subtree_control` on the current cgroup fails with `EBUSY` (no internal processes rule). Updated `cgroup.Setup` to resolve a sibling under the parent cgroup when `subtree_control` is already enabled there.
  - Verified live in a delegated `debian:13` container: `ti preflight` passed, `ti run` blocked `/opt/init-8/etc/pass.hash` and `/etc/shadow` with `Permission denied` while allowing writes in `/opt/init-8/box`, and `ti run --supervise` restarted a killed `s6` service (`PID 212 -> 216`).
  - Verified real `ext4 prjquota` enforcement via `ti-quota-helper`: 10 MB quota blocked unprivileged writes with `Disk quota exceeded`, shrinking below written data (4 MB < 7 MB) was refused, growing to 20 MB and shrinking to 8 MB both succeeded.
  - Verified `scripts/install.sh` syntax (`bash -n`) and fail-closed refusal in `debian:13` when `prjquota` is missing.
  - Updated `scripts/install.sh` to print `netbird up` output verbatim (handling both URL-only and URL + device code) and pause for Enter on `/dev/tty` before continuing.
  - Breakthrough: PTY testing caught a real bug in `internal/tui/tui.go` where multi-byte digit reads (`n > 1`) were ignored; fixed to iterate over non-escape bytes.
  - Added `internal/tui/tui_test.go` and verified `ti init`, `ti enter` (wrong pass no-echo + audit log without plaintext, real pass no-echo + locked shell), `ti configure` (no-echo + arrow keys + exact digits + real `ext4 prjquota`), and full `scripts/install.sh` end-to-end (including verbatim NetBird URL+code pause) inside a `debian:13` container via `podman`.
  - Breakthrough (live NetBird test against `https://vpn.arthurus36.cloud/`): Enrollment succeeded (`100.94.181.73`, Debian GNU/Linux 13, NetBird 0.86.1), and caught that NetBird 0.86.1 requires `CAP_NET_RAW` in addition to `CAP_NET_ADMIN` to bring up the WireGuard interface (`failed to create ipv4 raw socket: operation not permitted`). Updated `netbird.service` in `scripts/install.sh`.
  - Published public GitHub repo `https://github.com/wenzhe2024/TrustIssues`, updated `scripts/install.sh` to download & SHA256-verify release binaries when piped to `sudo bash`, and uploaded `v0.1.0` static release binaries.
