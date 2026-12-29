# TrustIssues (`ti`)

Native Linux sandbox for Debian 13 (Linux 6.12+) written in Go (`CGO_ENABLED=0`, statically linked).

## Install (Debian 13)

```bash
curl -fsSL https://raw.githubusercontent.com/wenzhe2024/TrustIssues/main/scripts/install.sh | sudo bash
```

## Architecture

- **Install folder & process name**: `/opt/init-8`, process name `init-8`.
- **Filesystem & signal isolation**: Landlock ABI 6 (`LANDLOCK_ACCESS_FS_*`, `LANDLOCK_ACCESS_NET_BIND_TCP` denied, `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, `LANDLOCK_SCOPE_SIGNAL`). Boxed processes can only write inside `/opt/init-8/box` and never see `/opt/init-8/etc`, `/opt/init-8/bin`, `/opt/init-8/logs`, host `$HOME`, `/root`, or the Netbird control socket.
- **Syscall restriction**: Seccomp-BPF blocks `SOCK_RAW`, `AF_PACKET`, `ptrace`, `mount`, `umount2`, `bpf`, `kexec_load`, `init_module`, `unshare`, `setns`, `io_uring_setup`, and other privileged syscalls.
- **Resource limits**:
  - CPU & Memory: cgroups v2 (`memory.max`, `cpu.max`). `ti` refuses to run if delegated cgroups v2 are unavailable (including plain Docker containers without cgroup delegation).
  - Disk: filesystem project quotas (`ext4 prjquota` or `XFS`). `ti configure` grows or shrinks the quota via `ti-quota-helper`, enforcing a floor that never shrinks below currently written bytes.
- **Networking**: Boxed processes run in an isolated network namespace bridged by `pasta` (`--tcp-ports none --udp-ports none --no-map-gw`) with `ti-gatekeeper` blocking private/internal IP/CIDR ranges (RFC1918, loopback, link-local, CGNAT, ULA, IPv4-mapped IPv6) and logging every blocked attempt.
- **Supervision**: `s6-svscan` is installed for service supervision inside the box.

## Credentials (Unrelated, No Fallback)

1. **One-Time Access Pass (`ti enter`, `ti configure`)**:
   - Generated once at install time, printed once on screen, never written to disk or logged.
   - Stored only as a salted Argon2id hash in `/opt/init-8/etc/pass.hash`.
   - Prompted with no echo on `/dev/tty` and zeroed from memory immediately after verification.
   - Failed attempts are logged (timestamp and count only, never the attempted value).
   - **Operational rule**: There is no recovery path, reset flag, or override command. If lost, TrustIssues must be reinstalled. (Because host root is trusted by necessity, this is an operational rule rather than a cryptographic lock against root.)
2. **SSH Root Password**:
   - Completely separate from the `ti` access pass. Neither is a fallback for the other.
   - Set to a known default at install time with `chage -d 0 root` (forced change on first login), with SSH bound to the Netbird interface (`wt0`) only.

## Building

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/ti ./cmd/ti
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/ti-gatekeeper ./cmd/ti-gatekeeper
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/ti-quota-helper ./cmd/ti-quota-helper
```

## Testing

```bash
go test -v ./...
```
