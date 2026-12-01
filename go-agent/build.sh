#!/bin/sh
# Builds compassvpn-agent for linux/amd64 and linux/arm64 into dist/.
#
# go.mod pins xray-core, Caddy, caddy-dns/cloudflare, node_exporter and
# xray-exporter.
#
#   ./build.sh                   build v0.0.1 with the pinned versions
#   VERSION=v0.1.0 ./build.sh    build a release
#   LATEST=1 ./build.sh          move every tool to its newest release first
set -eu
cd "$(dirname "$0")"
VERSION=${VERSION:-v0.0.1}

if [ "${LATEST:-}" = 1 ]; then
	# xray's tags aren't Go module versions, so pin the tag's commit.
	xray_tag=$(curl -fsSL https://api.github.com/repos/XTLS/Xray-core/releases/latest | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p')
	# The ^{} line, when there is one, is the commit an annotated tag points to.
	xray_commit=$(git ls-remote https://github.com/XTLS/Xray-core "refs/tags/$xray_tag" "refs/tags/$xray_tag^{}" | tail -1 | cut -f1)
	go get "github.com/xtls/xray-core@$xray_commit" github.com/caddyserver/caddy/v2@latest \
		github.com/caddy-dns/cloudflare@latest github.com/prometheus/node_exporter@latest \
		github.com/compassvpn/xray-exporter@latest
fi

go mod tidy
# Stamp xray-exporter like its own releases do, but with the commit's time, so builds stay reproducible.
app=github.com/compassvpn/xray-exporter/app
# Only download with an explicit version reports the commit.
commit=$(go mod download -json "$(go list -m -f '{{.Path}}@{{.Version}}' github.com/compassvpn/xray-exporter)" | sed -n 's/.*"Hash": "\([0-9a-f]*\)".*/\1/p')
stamp=$(go list -m -f "-X $app.buildVersion={{.Version}} -X $app.buildCommit=$commit -X $app.buildDate={{.Time.UTC.Format \"2006-01-02T15:04:05Z\"}}" github.com/compassvpn/xray-exporter)
ldflags="-s -w -buildid= -X main.version=$VERSION $stamp"
mkdir -p dist
for arch in amd64 arm64; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "$ldflags" -o "dist/compassvpn-agent-linux-$arch" .
done
(cd dist && sha256sum compassvpn-agent-linux-* > checksums.txt)
ls -l dist
