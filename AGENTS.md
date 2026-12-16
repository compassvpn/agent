# AGENTS.md

compassvpn-agent is one Go binary that turns a Debian or Ubuntu server into an Xray VPN node and pushes its metrics to a Prometheus remote write endpoint. The README covers install, commands and the on-disk layout.

## Layout

- `main.go`: the agent commands (`setup`, `start`, `stop`, `run`, `configs`, `logs`, `version`).
- `tools.go`: the linked tools (xray, Caddy, node-exporter, xray-exporter), run as `compassvpn-agent <tool>`.
- `env/`: the env file parser and every shared path and loopback port.
- `config/`: builds the xray config, the client links and Caddy's routes. `inbounds.json` holds the inbound templates.
- `front/`: builds Caddy's JSON config (TLS and plain HTTP fronts, decoy site, certificates).
- `cloud/`: Cloudflare DNS, WARP registration and the public IP lookup.
- `run/`: the main process. It builds configs, supervises the tools and runs the test and push loops.
- `setup/`: host preparation and the torrent nftables filter.
- `service/`: the systemd unit and the `start`, `stop`, `configs` and `logs` commands.
- `tester/`: tests each client link through a short-lived xray child.
- `metrics/`: scrapes the exporters and sends one remote write request.
- `logx/`: the logger.

## How it fits together

- Each tool runs as a child process of this same binary, supervised and restarted by `run`. Tools are the upstream code at the versions `go.mod` pins.
- The unit runs `setup` as full root before every start, then `run` sandboxed. `run` can write only the data, logs and run folders. Work that needs root belongs in `setup`, and every `setup` step must be idempotent, quick on repeat and log only what it changes.
- Keys, the UUID and the DNS names all derive from `IDENTIFIER`, so nothing secret is saved and links survive redeploys. Changing a derivation changes every client link.
- Caddy fronts the HTTP inbounds and reaches xray over abstract unix sockets named after the inbound tag. xray reads the TLS cert while it parses its config, so `run` starts Caddy first and waits for the cert.
- `run` writes the xray config to a temp file and checks it with `xray run -test` before it replaces the live one.
- `main.go` and `tools.go` build on Linux only. Other packages have `_other.go` stubs so they still build elsewhere.

## Making changes

- New setting: add it to `env.example` (embedded into the binary and written on first install) and read it with `env.Get(key, default)` or `env.On(key)`, keeping the same default in both places.
- New or changed inbound: edit `config/inbounds.json`, then check `fronted` and `noReplicas` in `config/build.go`, `tester.Parse` for the link format, and the client link helpers in `config/links.go`.
- New or changed public port: keep `setup.TCPPorts` and `setup.UDPPorts`, the reserved ports sysctl in `setup/setup.go`, `front.protocols` and the README's port list in sync. Loopback ports live in `env/env.go`.
- Paths: use the constants in `env/env.go`, never literal paths.
- Logging: use `logx` only, never slog's default logger, which the linked Caddy takes over. Lines are logfmt without a time field. At `DEBUG=false` log milestones, warnings and errors; put details in fields, each once. Don't hide keys, configs or links from logs.
- Dependencies: `LATEST=1 sh build.sh` moves every tool to its newest release. xray-core tags aren't Go module versions, so it is pinned by the tag's commit.
- Firewall: the agent manages only its own `inet compassvpn_torrent` nftables table. Don't add other firewall rules or conntrack tuning.
- No backward compatibility: when something replaces an old mechanism, remove the old names, fallbacks and leftovers instead of keeping aliases.

## Checks

There are no test files and none should be added. Verify a change with throwaway checks that you delete afterwards, and say in the PR what they showed. Run what CI runs:

```
gofmt -l .
GOOS=linux go vet ./...
sh build.sh
```

`GOOS=linux` matters on a non-Linux machine, since package main is Linux-only.

## Releases

Pushing a `vX.Y.Z` tag builds and publishes a release with `SHA256SUMS`. A tag with a hyphen is a pre-release, which `install.sh` skips. Non-tag builds report a `dev` version.

## Writing

This repo is public. Code comments, commit messages and PR bodies:

- say what changed or how it works, never why in terms of networks, ISPs or censorship;
- name no specific client apps;
- use the real config keys and terms, not shorthand;
- never include real server IPs, zone names, donor labels or keys, in code or examples.

A commit message is one short line saying what changed. A PR body is a brief plain description of the change.
