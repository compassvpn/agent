package setup

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestTorrentRules checks torrent.nft line by line, comments aside: the table
// reset, the chain, and for each pattern a rate-limited log rule followed by a
// counter drop rule, both matching the payload at its offset.
func TestTorrentRules(t *testing.T) {
	patterns := []struct {
		name, proto string
		offset      int // bits
		payload     string
	}{
		{"bt-dht-query", "udp", 0, "d1:ad2:id20:"},
		{"bt-dht-reply", "udp", 0, "d1:rd2:id20:"},
		{"bt-udp-tracker", "udp", 0, "\x00\x00\x04\x17\x27\x10\x19\x80"},
		{"bt-http-tracker", "tcp", 0, "GET /announce"},
		{"bt-tcp-handshake", "tcp", 0, "\x13BitTorrent prot"},
		{"bt-utp-handshake", "udp", 160, "\x13BitTorrent prot"},
	}
	want := []string{
		"table inet compassvpn_torrent",
		"delete table inet compassvpn_torrent",
		"table inet compassvpn_torrent {",
		"chain output {",
		"type filter hook output priority -10; policy accept;",
	}
	for _, p := range patterns {
		if len(p.payload) > 16 {
			t.Fatalf("%s: nft matches 128 bits at most", p.name)
		}
		ports := map[string]string{"udp": "{ 53, 443 }", "tcp": "443"}[p.proto]
		match := fmt.Sprintf("%s dport != %s @ih,%d,%d 0x%x", p.proto, ports, p.offset, len(p.payload)*8, p.payload)
		want = append(want, match+` limit rate 6/minute log prefix "`+p.name+`: "`, match+` counter drop comment "`+p.name+`"`)
	}
	want = append(want, "}", "}")

	var got []string
	for _, line := range strings.Split(torrentRules, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			got = append(got, line)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("torrent.nft:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
