# ServLab Firewall

Go firewall for Linux 5.10+ with XDP ingress, TC egress, REST API, SQLite, TUI and log-based Fail2Ban. Module: `github.com/MASHINISTPROJECT/servlab-firewall`.

## Build and run

Dependencies: Go 1.22+, clang/LLVM with BPF target, Linux headers, libbpf headers (`bpf/bpf_helpers.h`), and root or `CAP_BPF` + `CAP_NET_ADMIN`. XDP uses generic/SKB mode. TC egress rules attach through clsact to interfaces selected by `tc_interfaces` (default `all`: active non-loopback interfaces present at startup).

```sh
cp config.example.yaml config.yaml
# Set `interface` to the ingress NIC XDP should attach to.
make build
# API_TOKEN must already be exported in the shell/virtual environment; no .env is read.
: "${API_TOKEN:?export API_TOKEN before starting the API}"
sudo --preserve-env=API_TOKEN ./build/firewall --config config.yaml serve
```
`serve` attaches XDP + TC, starts the Fail2Ban log watcher and serves REST in the foreground. Stop with Ctrl-C or `sudo ./build/firewall --config config.yaml stop`. A fresh database defaults to `input=drop`, `output=allow`, `forwarding=allow`. WARNING: add an allow rule for your management SSH port before enabling input=drop on a remote host.

Configuration example:

```yaml
interface: eth0
api_addr: 127.0.0.1:8080
database: ./servlab-firewall.db
bpf_object: ./build/firewall_xdp.o
pid_file: /run/servlab-firewall.pid
tc_interfaces: all # or comma-separated: eth0,ens3
```

## Terminal UI

Run in a second terminal while `serve` is running:

```sh
./build/firewall --config config.yaml tui
```
Keys: `↑/↓` or `j/k` select; `a` add rule; `d`, then `y` delete; `r` refresh; `i/o/f` toggle group defaults; `b` edit Fail2Ban settings; `u` enter an IPv4 address to unban; `q` quit the UI (firewall keeps running). Rule add fields include rate limit, e.g. `10/min`. Fail2Ban settings can be edited in the TUI and take effect within about one second.

## CLI

```sh
./build/firewall --config config.yaml add --group input --port 2222 --protocol tcp --action allow --rate-limit 10/min
./build/firewall --config config.yaml list
./build/firewall --config config.yaml del 1
```
For live changes use the REST API or TUI. CLI writes SQLite but does not update a separately running daemon's maps immediately.

## REST API

- `GET /api/rules`
- `POST /api/rules` JSON: `{"group":"input","action":"allow","port":2222,"protocol":"tcp","rate_limit":"10/min"}`
- `DELETE /api/rules/{id}`
- `GET /api/whitelist`
- `POST /api/whitelist` JSON: `{"cidr":"192.0.2.10/32","comment":"management host"}`
- `DELETE /api/whitelist/{id}`
- `GET /api/status`
- `GET /api/defaults`; `POST /api/defaults/{group}` JSON: `{"action":"drop"}`
- `GET /api/fail2ban/settings`
- `PUT /api/fail2ban/settings` JSON fields: `enabled`, `threshold`, `window_seconds`, `ban_seconds`, `ssh_log`, `nginx_log`, `nginx_statuses`
- `GET /api/fail2ban/bans`; `DELETE /api/fail2ban/bans/{ipv4}` manually unbans an address

Example settings update:

```sh
curl -X PUT http://127.0.0.1:8080/api/fail2ban/settings \
  -H "Authorization: Bearer $API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"enabled":true,"threshold":5,"window_seconds":600,"ban_seconds":3600,"ssh_log":"/var/log/auth.log","nginx_log":"/var/log/nginx/access.log","nginx_statuses":[401,403]}'
```

Default Fail2Ban settings: enabled; 5 events per source IP within 600 seconds trigger a 3600-second ban; SSH log `/var/log/auth.log`; Nginx log `/var/log/nginx/access.log`; Nginx status codes 401 and 403. This is configurable through TUI/API. The watcher tails new log entries (does not replay old entries at startup), follows file rotation, and persists active IPv4 bans in SQLite. SSH parser recognizes common OpenSSH failed-auth lines; Nginx parser expects a standard access-log format. Ensure the firewall process can read the configured logs (usually run as root or grant read access).

All `/api/*` endpoints require `Authorization: Bearer $API_TOKEN`, including requests from local `curl`. `API_TOKEN` is read directly from the process environment; no `.env` file is loaded. The API refuses to start `serve` if the variable is unset. Export it from your shell/virtual environment, and use `sudo --preserve-env=API_TOKEN` when launching as root. The TUI is the sole exception: it connects to loopback only and sends a local-TUI marker; remote requests cannot use that exception. Do not forward `X-ServLab-Local-TUI` through a reverse proxy. Keep the API bound to `127.0.0.1:8080` unless you need remote clients; if exposed, use TLS at a trusted proxy.

Example authenticated request:

```sh
curl -H "Authorization: Bearer $API_TOKEN" http://127.0.0.1:8080/api/rules
```

## Enforcement semantics and limits

- XDP ingress enforces `input` on the configured `interface`. TC clsact egress enforces `output` for locally generated packets and `forwarding` for routed packets (`ingress_ifindex != 0`). TC attaches to selected interfaces at startup; new interfaces require restart.
- IPv4 TCP/UDP are parsed. IPv6, fragments, malformed packets, non-IP and other protocols pass through. Source CIDR can be combined with port/protocol; duplicate selector keys are unsupported.
- `rate_limit` is per source IPv4 for a matching `allow` rule. Example `10/min` permits an initial burst of 10, then refills at 10 packets per minute; excess packets are dropped. Rate limits on `drop` rules are rejected.
- Whitelist entries are persisted in SQLite and apply as a **full bypass**: a matching source IPv4 skips bans and all input/output/forwarding rules (including rate limits). Manage entries in the TUI with `w` to open the whitelist, `a` to add an address/CIDR, and `x` to remove the selected entry. This grants broad trust: a mistaken or overly broad CIDR can disable firewall protection for those sources; verify every entry carefully.
- Fail2Ban is log-driven (SSH auth failures + selected Nginx 4xx responses), not a TCP-SYN counter. Only IPv4 sources are banned; the current BPF parser does not enforce IPv6 bans. Put trusted reverse proxies in mind: Nginx's first access-log field must identify the real client IP, or the proxy IP may be banned.
- Test in a VM/network namespace first. A DROP policy or Fail2Ban ban can cut off remote access; use console access and allow-list management addresses.

## Development

```sh
make build
make test
```
