package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"google.golang.org/protobuf/proto"

	"github.com/compassvpn/agent/env"
)

// testBuild builds the config for one REALITY inbound, with a geosite.dat
// that has only the code given.
func testBuild(t *testing.T, e env.Env, code string) *Result {
	t.Helper()
	dir := t.TempDir()
	b, _ := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: code,
		Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "tracker.example"}}}}})
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	e["IDENTIFIER"], e["XRAY_INBOUNDS"] = "node1", "vless-tcp-reality-direct"
	r, err := build(Input{Env: e, ServerIP: "203.0.113.10"}, false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func torrentRules(r *Result) list {
	var out list
	for _, x := range asList(asDict(r.Xray["routing"])["rules"]) {
		if x.(dict)["outboundTag"] == "block-torrent" {
			out = append(out, x)
		}
	}
	return out
}

func TestAntiAbuse(t *testing.T) {
	bt := dict{"outboundTag": "block-torrent", "protocol": list{"bittorrent"}}
	path := dict{"outboundTag": "block-torrent", "attrs": dict{":path": "info_hash="}}
	sites := dict{"outboundTag": "block-torrent", "domain": list{trackerSites}}
	for _, tc := range []struct {
		name, antiAbuse, code string
		want                  list
	}{
		{"off", "false", "CATEGORY-PUBLIC-TRACKER", list{bt}},
		{"on", "true", "CATEGORY-PUBLIC-TRACKER", list{bt, path, sites}},
		{"no tracker category", "true", "PRIVATE", list{bt, path}},
	} {
		r := testBuild(t, env.Env{"ANTI_ABUSE": tc.antiAbuse}, tc.code)
		if got := torrentRules(r); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: block-torrent rules = %v, want %v", tc.name, got, tc.want)
		}
		if dns, ok := r.Xray["dns"]; ok {
			t.Errorf("%s: dns = %v, want none without CUSTOM_DNS", tc.name, dns)
		}
	}
}

// TestTorrentRulesInXray runs the block-torrent rules in xray behind a VLESS
// inbound with the agent's sniffing settings. Whatever the rules let through
// reaches a server that answers "ok".
func TestTorrentRulesInXray(t *testing.T) {
	r := testBuild(t, env.Env{"ANTI_ABUSE": "true"}, "CATEGORY-PUBLIC-TRACKER")
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			c.Read(make([]byte, 4096))
			c.Write([]byte("ok"))
			c.Close()
		}
	}()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	id := uuid.New()
	cfg, _ := json.Marshal(dict{
		"log": dict{"loglevel": "none"},
		"inbounds": list{dict{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": dict{"clients": list{dict{"id": id.String()}}, "decryption": "none"},
			"sniffing": asDict(r.Xray["inbounds"].(list)[1])["sniffing"]}}, // the REALITY inbound's
		// freedom blocks loopback for VLESS users unless a final rule allows it
		"outbounds": list{dict{"protocol": "freedom", "settings": dict{"redirect": target.Addr().String(),
			"finalRules": list{dict{"action": "allow", "ip": list{"127.0.0.1"}}}}},
			dict{"tag": "block-torrent", "protocol": "blackhole"}},
		"routing": dict{"rules": torrentRules(r)},
	})
	c, err := core.LoadConfig("json", bytes.NewReader(cfg))
	if err != nil {
		t.Fatal(err)
	}
	x, err := core.New(c)
	if err == nil {
		err = x.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()

	for _, tc := range []struct {
		name, data string
		blocked    bool
	}{
		{"announce", "GET /announce?info_hash=%124Vx&peer_id=x HTTP/1.1\r\nHost: tracker.other\r\n\r\n", true},
		{"scrape", "GET /scrape?info_hash=%124Vx HTTP/1.1\r\nHost: tracker.other\r\n\r\n", true},
		{"tracker domain", "GET / HTTP/1.1\r\nHost: tracker.example\r\n\r\n", true},
		{"handshake", "\x13BitTorrent protocol" + strings.Repeat("\x00", 48), true},
		{"other request", "GET /?info=hash HTTP/1.1\r\nHost: www.example.org\r\n\r\n", false},
	} {
		conn, err := net.Dial("tcp", fmt.Sprint("127.0.0.1:", port))
		if err != nil {
			t.Fatal(err)
		}
		// VLESS version 0, the user, no addons, then TCP to 192.0.2.1:80.
		req := append(append([]byte{0}, id.Bytes()...), 0, 1, 0, 80, 1, 192, 0, 2, 1)
		conn.Write(append(req, tc.data...))
		conn.(*net.TCPConn).CloseWrite()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		got, _ := io.ReadAll(conn)
		conn.Close()
		if passed := bytes.HasSuffix(got, []byte("ok")); passed == tc.blocked {
			t.Errorf("%s: passed = %v, want %v", tc.name, passed, !tc.blocked)
		}
	}
}
