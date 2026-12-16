package setup

import (
	_ "embed"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/compassvpn/agent/logx"
)

// ANTI_ABUSE's nftables script. It replaces only its own table.
//
//go:embed torrent.nft
var torrentRules string

// A missing nft or a rejected ruleset only warns.
func TorrentFilter(on bool) {
	if !on {
		// fails with no table or no nft, which is fine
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

// The drop counters, which restart whenever setup loads the filter.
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
