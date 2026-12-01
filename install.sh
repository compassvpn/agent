#!/bin/sh
# Installs or updates compassvpn-agent in /root/compassvpn from the latest release.
# As root:
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/compassvpn/agent/main/install.sh)"
# A first install writes /root/compassvpn/env and stops so you can fill it in, unless
# a filled-in /root/compassvpn/env is already there.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }
case $(uname -m) in
x86_64) arch=amd64 ;;
aarch64) arch=arm64 ;;
*) echo "The agent runs on amd64 and arm64 only." >&2; exit 1 ;;
esac
bin=compassvpn-agent-linux-$arch
url=https://github.com/compassvpn/agent/releases/latest/download
tmp=$(mktemp -d -p /var/tmp)
trap 'rm -rf "$tmp"' EXIT
curl -fsSLo "$tmp/$bin" "$url/$bin"
curl -fsSLo "$tmp/SHA256SUMS" "$url/SHA256SUMS"
(cd "$tmp" && grep " $bin\$" SHA256SUMS | sha256sum -c --quiet)
chmod +x "$tmp/$bin"
"$tmp/$bin" start
