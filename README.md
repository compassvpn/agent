# Compass VPN Agent

One binary that turns a fresh server into an [Xray](https://github.com/XTLS/Xray-core) VPN node
and sends its metrics to Grafana. [Guide](https://www.compassvpn.org/installation/)

## Install

Debian 12+ or Ubuntu 22.04+, amd64 or arm64. As root:

```
bash -c "$(curl -fsSL https://raw.githubusercontent.com/compassvpn/agent/main/install.sh)"
```

The first run writes /root/compassvpn/env and stops. Fill it in, then run `compassvpn-agent start`.

- Update: run the install command again.
- Change a setting: edit /root/compassvpn/env, then run `compassvpn-agent start`.
- Remove: `compassvpn-agent stop`, then `rm -rf /root/compassvpn /usr/local/bin/compassvpn-agent`.

## Ports

If the server has a firewall, open these:

- TCP: 443, 2053, 2083, 2087, 8080, 8443, 8880, and 8000 for vless-raw-http-direct
- UDP: 8443, and 53 for vless-xdns-direct
- ICMP: echo request (ping), for vless-xicmp-direct

## Anti-abuse

With `ANTI_ABUSE=true` the agent blocks:

- torrent trackers, DHT, uTP and BitTorrent handshakes
- outbound TCP to abuse ports, such as SMTP, telnet and SMB
- new outbound connections to any port outside a list of common ones (web, DNS, mail, SSH, the Cloudflare ports, WARP, and messaging and call ports), which stops encrypted peer connections. The list is in `setup/torrent.nft`.

## Commands

```
compassvpn-agent start       install and start with /root/compassvpn/env
compassvpn-agent stop        stop and remove the unit, keep /root/compassvpn
compassvpn-agent configs     client links and their last test results
compassvpn-agent logs [-f]   the agent's logs
compassvpn-agent version     agent and tool versions
```

## Files

```
/root/compassvpn/
├── compassvpn-agent
├── env
├── data/   certificates, WARP accounts, geo files, config-links.txt
├── logs/   xray and Caddy logs
└── run/    generated xray and Caddy configs
```

The agent also sets sysctls, adds swap, caps the journal and sets the timezone to UTC.

## Build

```
sh build.sh              # dist/compassvpn-agent-linux-amd64 and -arm64
LATEST=1 sh build.sh     # update every tool to its newest release first
```

Pushing a `vX.Y.Z` tag publishes a release. Tags with a hyphen are pre-releases, which install.sh
skips.
