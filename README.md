# Compass VPN Agent

One Go binary that turns a fresh server into an [Xray](https://github.com/XTLS/Xray-core) VPN node
and pushes its metrics to your manager's Grafana. It links xray-core, Caddy, node_exporter and
xray-exporter. [Guide](https://www.compassvpn.org/installation/)

## Install

Debian 12+ or Ubuntu 22.04+, amd64 or arm64. As root:

```
bash -c "$(curl -fsSL https://raw.githubusercontent.com/compassvpn/agent/main/install.sh)"
```

The first run writes /root/compassvpn/env and stops. Fill it in, then run `compassvpn-agent start`.

- Update: run the install command again.
- Change a setting: edit /root/compassvpn/env, then run `compassvpn-agent start`.
- Remove: `compassvpn-agent stop`, then `rm -rf /root/compassvpn /usr/local/bin/compassvpn-agent`.

## Commands

```
compassvpn-agent start       install and start with /root/compassvpn/env
compassvpn-agent stop        stop and remove the units, keep /root/compassvpn
compassvpn-agent configs     client links and their last test results
compassvpn-agent logs [-f]   the agent's journal
compassvpn-agent version     agent and tool versions
```

## Files

```
/root/compassvpn/
├── compassvpn-agent
├── env
├── data/   certificates, WARP accounts, geo files, config-links.txt
├── logs/   xray and Caddy access and error logs, rotated at 100 MB, 2 kept
└── run/    the generated xray and Caddy configs
```

`setup` also tunes the host: sysctls, swap, the journal cap and the UTC timezone.

## Ports

The agent leaves the firewall alone. If you run one, open:

- TCP 443, 2053, 2083, 2087, 8080, 8443 and 8880, and UDP 8443
- TCP 8000 with `vless-raw-http-direct`
- UDP 53 with `vless-xdns-direct`, which also adds an NS record, `c.<zone>` or the next free
  letter, for the node's direct name

## Build

```
sh build.sh              # dist/compassvpn-agent-linux-amd64 and -arm64
LATEST=1 sh build.sh     # move every tool to its newest release first
```

Pushing a `vX.Y.Z` tag publishes a release. A tag with a hyphen is a pre-release, which install.sh
skips.
