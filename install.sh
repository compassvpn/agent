#!/bin/sh
# Installs compassvpn-agent from the latest release and starts it. Run it
# again to update. As root:
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/compassvpn/agent/main/install.sh)"
# It uses the installed settings, else ./env_file, else writes ./env_file from
# the example and stops so you can fill it in. A path as the first argument
# picks the env file.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }
if [ $# -gt 0 ]; then
	env=$1
elif [ -f /etc/compassvpn/env ]; then
	env=/etc/compassvpn/env
else
	env=env_file
fi
if [ ! -f "$env" ]; then
	curl -fsSLo "$env" https://raw.githubusercontent.com/compassvpn/agent/main/env_file.example
	echo "Wrote $env. Fill it in, then run this command again."
	exit
fi
bin=compassvpn-agent-linux-$(dpkg --print-architecture)
url=https://github.com/compassvpn/agent/releases/latest/download
tmp=$(mktemp -d -p /var/tmp)
trap 'rm -rf "$tmp"' EXIT
curl -fsSLo "$tmp/$bin" "$url/$bin"
curl -fsSLo "$tmp/SHA256SUMS" "$url/SHA256SUMS"
(cd "$tmp" && grep " $bin\$" SHA256SUMS | sha256sum -c --quiet)
chmod +x "$tmp/$bin"
"$tmp/$bin" start "$env"
