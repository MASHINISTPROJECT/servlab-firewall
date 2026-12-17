# ServLab Firewall

Go/XDP firewall MVP for Linux 5.10+. Module: `github.com/MASHINISTPROJECT/servlab-firewall`.

## Build and run

Dependencies: Go 1.22+, clang/LLVM with BPF target, Linux headers, libbpf headers (`bpf/bpf_helpers.h`), Linux 5.10+, and root or `CAP_BPF` + `CAP_NET_ADMIN` (XDP attach commonly needs both). The default attach mode is generic/SKB for broader NIC compatibility.

```sh
cp config.example.yaml config.yaml
make bpf
go build -o firewall ./cmd/firewall
sudo ./firewall --config config.yaml serve
```
`serve` attaches the program and serves REST in the foreground. `start` attaches in foreground without the API. Stop either process with Ctrl-C or `sudo ./firewall --config config.yaml stop`; it signals the PID recorded in `pid_file` and detaches XDP. Rules/defaults are persisted in SQLite. A fresh database defaults to `input=drop`, `output=allow`, `forwarding=allow` (allow corresponds to XDP_PASS). WARNING: input=drop blocks inbound IPv4 TCP/UDP packets unless an allow rule matches; on a remote server, add an allow rule for your management SSH port before starting XDP, or you may lock yourself out.

## Terminal UI

Run the API/XDP service in one terminal, then open the interactive TUI in another:

```sh
./firewall --config config.yaml tui
```
The TUI manages rules live through the REST API. Use arrows or `j`/`k` to select, `a` to add, `d` then `y` to delete, `r` to refresh, `i`/`o`/`f` to toggle the corresponding default between drop and allow, and `q` to quit. It shows current XDP status, interface, defaults, and rules. Changing `input` to drop can block remote access; keep an allow rule for your SSH port.

## CLI

```sh
./firewall --config config.yaml add --group input --port 22 --protocol tcp --action allow
./firewall --config config.yaml list
./firewall --config config.yaml del 1
```
Rules created via CLI while the API daemon is running are persisted but are not immediately synchronized into its live maps; use the REST API for live changes or restart `serve`.

## REST

- `GET /api/rules`
- `POST /api/rules` JSON: `{"group":"input","action":"allow","port":22,"protocol":"tcp"}`
- `DELETE /api/rules/{id}`
- `GET /api/status`
- `GET /api/defaults`
- `POST /api/defaults/{group}` JSON: `{"action":"drop"}`

To change an already-created database live, run `curl -X POST http://127.0.0.1:8080/api/defaults/input -H 'Content-Type: application/json' -d '{"action":"drop"}'`. Fresh databases now start with `input=drop`.

API binds to `127.0.0.1:8080` by default. Put it behind an authenticated local proxy before exposing it; authentication/TLS are not included in this prototype.

## Current XDP semantics / limits

The first implementation deliberately starts with XDP plus the Go loader, then the SQLite/API/CLI layer. XDP parses Ethernet + IPv4 TCP/UDP and uses a selector hash map and a source-IP LPM trie plus per-group default-action array. Selector rules are checked for exact `(group, protocol, destination port)`, protocol-only, port-only, and wildcard keys. Source CIDR rules use LPM. If independently matching selector and source rules conflict, `drop` wins.

- XDP is ingress-only. At this stage every supported ingress packet is classified as `input`; `output` and `forwarding` default values are stored, but separate egress/forwarding enforcement requires additional attach points (e.g. TC/cgroup) and is not falsely reported as active.
- Source CIDR cannot yet be combined with port/protocol. `rate_limit` is schema-validated but rate-limit enforcement is not implemented; these combinations are rejected at creation.
- IPv6, fragments, non-TCP/UDP IP, and malformed/unsupported traffic are passed through. Rule priority/order and duplicate selectors are not yet supported.
- Use a test VM/network namespace first. An XDP DROP rule can sever remote access.

## Development

```sh
make bpf
go test ./...
```

**Licensed under the Apache License, Version 2.0.**
