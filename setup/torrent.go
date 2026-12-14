package setup

import (
	_ "embed"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/compassvpn/agent/logx"
)

// torrentRules is the torrent filter for ANTI_ABUSE: an nftables script that
// replaces the inet compassvpn_torrent table and touches nothing else. Besides
// the torrent patterns, it limits new outbound connections to common ports.
//
//go:embed torrent.nft
var torrentRules string

// TorrentFilter loads the torrent filter, or deletes its table when on is
// false. A missing nft or a ruleset the host rejects only gets a warning.
func TorrentFilter(on bool) {
	if !on {
		// This fails when there's no table or no nft, which is fine.
		if exec.Command("nft", "delete", "table", "inet", "compassvpn_torrent").Run() == nil {
			logx.Info("Torrent filter removed")
		}
		return
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(torrentRules)
	if err := run(cmd); err != nil {
		logx.Warn("Couldn't load the torrent filter", "error", err)
		return
	}
	logx.Info("Torrent filter loaded")
}

var dropRE = regexp.MustCompile(`counter packets (\d+) bytes \d+ drop comment "([^"]+)"`)

// TorrentDrops returns the torrent filter's drop counters as
// torrent_dropped_packets_total series in the text format, or "" when the
// table isn't there. The counters restart at 0 whenever setup loads the filter.
func TorrentDrops() string {
	out, err := exec.Command("nft", "list", "table", "inet", "compassvpn_torrent").Output()
	if err != nil {
		return ""
	}
	text := "# TYPE torrent_dropped_packets_total counter\n"
	for _, m := range dropRE.FindAllStringSubmatch(string(out), -1) {
		text += fmt.Sprintf("torrent_dropped_packets_total{pattern=%q} %s\n", m[2], m[1])
	}
	return text
}
