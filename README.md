# Compass VPN Agent

`compassvpn-agent` is one Go binary that turns a fresh server into an [Xray](https://github.com/XTLS/Xray-core)
VPN node and ships its metrics to your manager's Grafana. It links xray-core, Caddy with the
Cloudflare DNS module, node_exporter and xray-exporter at the versions go.mod pins, and runs each of
them as a child process of itself.

- [Full guide](https://www.compassvpn.org/installation/)
- [Features](https://www.compassvpn.org/features/)

## Install

You need a fresh Debian 11+ or Ubuntu 22.04+ server with root access, and the values from your
[manager setup](https://www.compassvpn.org/installation/manager-setup/). As root:

```
curl -fsSLo compassvpn-agent https://github.com/compassvpn/agent/releases/latest/download/compassvpn-agent-linux-$(dpkg --print-architecture)
curl -fsSLo env_file https://raw.githubusercontent.com/compassvpn/agent/main/env_file.example
nano env_file   # paste the values from your manager setup
chmod +x compassvpn-agent && ./compassvpn-agent start env_file
```

Metrics show up in your Grafana within 5 to 10 minutes.

## Commands

```
compassvpn-agent start [env_file]   install and start the agent (default ./env_file)
compassvpn-agent stop               stop and remove the install, keep certificates and WARP accounts
compassvpn-agent update             install the latest GitHub release
compassvpn-agent configs            client links with their last test results
compassvpn-agent logs [-f]          the agent's journal
compassvpn-agent version            agent and tool versions
compassvpn-agent setup | run        what the systemd unit runs
compassvpn-agent xray | caddy | node-exporter | xray-exporter [args]   run a linked tool
```

## How it runs

`start` copies env_file to /etc/compassvpn/env, installs the binary to /usr/local/bin and writes one
unit, compassvpn-agent.service, plus the update and redeploy timers when AUTO_UPDATE and
REDEPLOY_INTERVAL ask for them. The unit runs `compassvpn-agent setup` as full root before every start,
then `compassvpn-agent run` sandboxed with two capabilities (bind low ports, network admin):

```
compassvpn-agent run                          configs, supervisor, link tests, metrics push
├─ compassvpn-agent caddy run                 TLS and HTTP fronts, decoy site, certificates
├─ compassvpn-agent xray run                  the proxy
├─ compassvpn-agent xray-exporter             xray stats and access log metrics
├─ compassvpn-agent node-exporter             host metrics
└─ compassvpn-agent xray run (every 5 min)    link tests
```

`run` finds the public IP, sets the Cloudflare records, starts Caddy, waits for the certificate
(xray reads it while it parses its config), builds and checks the xray config, then starts xray and
the exporters. A tool that exits starts again after 5 seconds, and its output goes to the journal
prefixed with `tool=<name>`. Every 5 minutes it tests every link and pushes the metrics.

Certificates come from Let's Encrypt through Caddy, with a Cloudflare DNS challenge. WARP runs
inside xray as WireGuard outbounds with `noKernelTun`, so the host's network stays as it is. WARP
accounts are saved and reused. Cloudflare allows about 6 signups in a row, so a new node in warp mode
starts on the direct outbound and moves to WARP once the rest register, 5 minutes apart.

Caddy reaches xray over abstract unix sockets named after the inbound tags, so xray has no internal
ports. Ports:

- public: TCP 443, 2083, 2087 and 8000 (xray), TCP 2053, 8080, 8443 and 8880 and UDP 8443 (Caddy),
  UDP 53 (xray, only with vless-xdns-direct);
- loopback: 25000 (vpn_config), 29100 (node-exporter), 29550 (xray-exporter), 54321 (xray API).

Files: /etc/compassvpn/env, /usr/local/bin/compassvpn-agent, /var/lib/compassvpn (certificates, geo
files, WARP accounts, links.txt), /run/compassvpn (generated configs),
/var/log/compassvpn/xray_access.log (rotated at 100 MB).

## DNS tunnel inbound

`vless-xdns-direct` is opt-in: add it to `XRAY_INBOUNDS`. It runs VLESS over mKCP inside DNS
queries and answers with xray's XDNS finalmask. Clients send their queries to public resolvers
(`XDNS_RESOLVERS`, udp://8.8.8.8:53 and udp://1.1.1.1:53 by default), and the resolvers pass them
on to this server's UDP port 53. It's slow, so it suits messaging, not video.

When it's on, `run` adds a Cloudflare NS record that hands the tunnel name to the node's direct
name. The name is `c.<zone>`, or the next letter (`d`, `e` and so on) when a record already uses
it, and a node keeps the letter it has. xray binds UDP 53 on the host's own IPv4, so a resolver
stub on 127.0.0.53 can stay. The link carries the resolvers, the tunnel name and the client's
mKCP `mtu` and `tti`. Turning XDNS off or changing the IP leaves the old NS record. The access log
shows `fd00::` addresses for these clients, not their real IPs.

## Code

```
main.go     the CLI
tools.go    the linked tools; xray's run command and node_exporter's main are rebuilt here, since Go can't import them
env/        the env file, shared paths and ports
logx/       logfmt logger
config/     the xray config and client links, pinned by the golden files in config/testdata
front/      Caddy's JSON config: TLS and HTTP fronts, decoy site, certificates
cloud/      Cloudflare DNS, WARP registration, public IP lookup
run/        the main process: start order, supervisor, test and push loops
tester/     link parser, link test, vpn_config
metrics/    scrape, relabel, remote write
setup/      host setup: sysctls, swap, conntrack, UFW, journald, geo files
service/    systemd units, start, stop, update, configs, logs
```

## Build and release

go.mod pins xray-core, Caddy, caddy-dns/cloudflare, node_exporter and xray-exporter. xray's tags
aren't Go module versions, so go.mod pins the tag's commit.

```
sh build.sh               # dev build: dist/compassvpn-agent-linux-amd64 and -arm64
ARCH=arm64 sh build.sh    # one architecture
LATEST=1 sh build.sh      # move every tool to its newest release first
```

Releases come from tags. Pushing a `vX.Y.Z` tag runs `.github/workflows/build-release.yml`, which
checks the code (gofmt, go vet, go test), builds both architectures with the tag as the version, and
publishes a GitHub release with the binaries and `SHA256SUMS`. A tag with a hyphen, such as
`v0.1.0-rc.1`, becomes a pre-release. `update` installs a newer release after checking its sha256,
and never installs a pre-release.
