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

- TCP: 443, 2053, 2083, 2087, 8000, 8080, 8443, 8880
- UDP: 53, 8443

## Anti-abuse

With `ANTI_ABUSE=true` the agent blocks:

- HTTP tracker requests, which have `info_hash=` in the path
- the public tracker domains in `geosite:category-public-tracker`, and the HTTPS and WebSocket
  trackers in [XIU2's tracker list](https://github.com/XIU2/TrackersListCollection), which the
  agent downloads at start when its copy is over a day old
- outbound TCP to abuse ports, such as SMTP, telnet, SMB and old P2P apps
- DHT, UDP tracker and uTP packets, HTTP tracker announces and BitTorrent handshakes, with an
  nftables filter in the kernel

Plain BitTorrent handshakes are blocked even with `ANTI_ABUSE=false`.

The kernel filter is the `inet compassvpn_torrent` table, and `compassvpn-agent stop` deletes it. It
needs nft from the nftables package. Without nft the agent logs a warning and starts anyway. Its drop
counts go out with the metrics as `torrent_dropped_packets_total`. The filter only sees traffic on the direct outbound: WARP
traffic leaves encrypted through Cloudflare, so only the xray rules apply to it.

Encrypted peer connections still get through when a client finds the peers through peer exchange
(PEX), and no UDP ports are blocked.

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
