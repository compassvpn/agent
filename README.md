# Compass VPN Agent

`compassvpn-agent` is one Go binary that turns a fresh server into an [Xray](https://github.com/XTLS/Xray-core)
VPN node and ships its metrics to your manager's Grafana. It links xray-core, Caddy with the
Cloudflare DNS module, node_exporter and xray-exporter at the versions go.mod pins, and runs each of
them as a child process of itself.

- [Full guide](https://www.compassvpn.org/installation/)
- [Features](https://www.compassvpn.org/features/)

## Install

You need a fresh Debian 12+ or Ubuntu 22.04+ server, amd64 or arm64, with root access, and the
values from your [manager setup](https://www.compassvpn.org/installation/manager-setup/). As root:

```
bash -c "$(curl -fsSL https://raw.githubusercontent.com/compassvpn/agent/main/install.sh)"
```

It downloads the latest release for the server's CPU, checks it against `SHA256SUMS` and installs
it in /root/compassvpn. A first install then writes /root/compassvpn/env from the example and stops. Fill it
in with the values from your manager setup and run `compassvpn-agent start`. Metrics show up in your
Grafana within 5 to 10 minutes. If a filled-in /root/compassvpn/env is already there, the first run
starts the agent right away.

To update, run the install command again. It keeps /root/compassvpn/env. To change a setting, edit
/root/compassvpn/env and run `compassvpn-agent start`. To remove the agent, run `compassvpn-agent stop`,
then `rm -rf /root/compassvpn /usr/local/bin/compassvpn-agent`.

## Commands

```
compassvpn-agent start              install this binary in /root/compassvpn and start it with /root/compassvpn/env
compassvpn-agent stop               stop the agent and remove its units, keep /root/compassvpn and the command
compassvpn-agent configs            client links with their last test results
compassvpn-agent logs [-f]          the agent's journal
compassvpn-agent version            agent and tool versions
compassvpn-agent setup | run        what the systemd unit runs
compassvpn-agent xray | caddy | node-exporter | xray-exporter [args]   run a linked tool
```

## How it runs

`start` installs the binary in /root/compassvpn, links the `compassvpn-agent` command in /usr/local/bin
to it and writes one unit, compassvpn-agent.service, plus a redeploy timer when REDEPLOY_INTERVAL
asks for one. The unit runs `compassvpn-agent setup` as full root before every start, then
`compassvpn-agent run` sandboxed with two capabilities (bind low ports, network admin):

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

xray-exporter labels clients by country, city and ASN from the free GeoLite2 files. With `DBIP_KEY`
set, it downloads db-ip's IP to Location + ISP database instead and checks for a new release daily.

Caddy reaches xray over abstract unix sockets named after the inbound tags, so xray has no internal
ports. Ports:

- public: TCP 443, 2083, 2087 and 8000 (xray), TCP 2053, 8080, 8443 and 8880 and UDP 8443 (Caddy),
  UDP 53 (xray, only with vless-xdns-direct);
- loopback: 25000 (vpn_config), 29100 (node-exporter), 29550 (xray-exporter), 54321 (xray API).

The agent leaves the firewall alone. If you run one on the server or at your provider, open the
public ports in it.

Everything the agent keeps is in /root/compassvpn:

```
/root/compassvpn/
├── compassvpn-agent   the binary
├── env                the settings
├── data/              certificates, WARP accounts, geo files, links.txt
├── logs/              xray_access.log, rotated at 100 MB
└── run/               the generated xray and Caddy configs
```

`run` can write only to data/, logs/ and run/. Outside /root/compassvpn are the units, the command link
and what `setup` changes on the host: sysctls, swap, the journal cap, the UTC timezone and a
hostname line in /etc/hosts.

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
install.sh  downloads the latest release, checks it and runs start
main.go     the CLI
tools.go    the linked tools; xray's run command and node_exporter's main are rebuilt here, since Go can't import them
env/        the env file, shared paths and ports
logx/       logfmt logger
config/     the xray config and client links
front/      Caddy's JSON config: TLS and HTTP fronts, decoy site, certificates
cloud/      Cloudflare DNS, WARP registration, public IP lookup
run/        the main process: start order, supervisor, test and push loops
tester/     link parser, link test, vpn_config
metrics/    scrape, relabel, remote write
setup/      host setup: sysctls, swap, journald, geo files
service/    systemd units, start, stop, configs, logs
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
checks the code (gofmt, go vet), builds both architectures with the tag as the version, and
publishes a GitHub release with the binaries and `SHA256SUMS`. A tag with a hyphen, such as
`v0.1.0-rc.1`, becomes a pre-release, which install.sh skips.
