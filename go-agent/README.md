# compassvpn-agent

One Go binary that replaces the Docker, Ansible and Python agent. It links xray-core, Caddy with the
Cloudflare DNS module, node_exporter and xray-exporter at the versions go.mod pins, and runs each of
them as a child process of itself.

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
config/     port of xray-config/config.py: the xray config and links, golden-tested against config.py's output
front/      Caddy's JSON config, in place of the nginx templates and acme.sh
cloud/      Cloudflare DNS, WARP registration, public IP lookup
run/        the main process: start order, supervisor, test and push loops
tester/     link parser and the link test xray-knife used to do, vpn_config
metrics/    Alloy's old job: scrape, relabel, remote write
setup/      host setup from agent.yml: sysctls, swap, conntrack, UFW, journald, geo files
service/    systemd units, start, stop, update, configs, logs
```

## Versions and build

go.mod is the version list for xray-core, Caddy, caddy-dns/cloudflare, node_exporter and
xray-exporter. xray's tags aren't Go module versions, so go.mod pins the tag's commit.

```
./build.sh                  # v0.0.1: dist/compassvpn-agent-linux-amd64, -arm64 and checksums.txt
VERSION=v0.1.0 ./build.sh   # a release
LATEST=1 ./build.sh         # move every tool to its newest release first
```

Builds stay at v0.0.1 until the first release. The same commit and Go version give the same bytes.

A release is a GitHub release on compassvpn/agent with those three files. Pushing a `vX.Y.Z` tag
runs `.github/workflows/go-agent.yml`: it builds them, runs the tests on amd64 and arm64, runs
`setup` twice on Ubuntu 22.04, 24.04 and 26.04 for both, and then publishes the release. Every
change to go-agent/ runs the same checks without publishing. A tag with a hyphen, such as
v0.1.0-rc.1, is a pre-release. `update` reads the latest release, never a pre-release, installs a
newer tag after checking its sha256, and the new binary rewrites the units.

## Changes from the Docker agent

- Certificates come from Let's Encrypt through Caddy over Cloudflare DNS, not acme.sh. `SSL_PROVIDER` is
  gone, since ZeroSSL is no longer an option.
- WARP runs inside xray as WireGuard outbounds with `noKernelTun`, so the host's network stays as it
  is. Accounts are saved and reused. Cloudflare allows about 6 signups in a row, so a new node in warp
  mode starts on the direct outbound and moves to WARP once the rest register, 5 minutes apart.
- The decoy is a plain reverse proxy. nginx's host name rewrite never touched the gzip pages
  browsers get.
- The link test uses our own link parser with the linked xray, in place of xray-knife.
- monit's job is the supervisor in `run`. Alloy's job is metrics/.
