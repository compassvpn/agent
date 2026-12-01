package tester

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/compassvpn/agent/config"
	"github.com/compassvpn/agent/env"
	creflect "github.com/xtls/xray-core/common/reflect"
	"github.com/xtls/xray-core/infra/conf"
)

// fixtureLinks reads the golden links in config/testdata.
func fixtureLinks(t *testing.T) []string {
	b, err := os.ReadFile("../config/testdata/links.txt")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(b))
}

// strict decodes b into v and fails on any key v lacks, since xray drops
// unknown keys without an error.
func strict(t *testing.T, name string, b []byte, v any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		t.Errorf("%s: %v", name, err)
	}
}

func TestParse(t *testing.T) {
	links := fixtureLinks(t)
	if len(links) != 17 {
		t.Fatalf("got %d links, want 17", len(links))
	}
	seen := map[string]int{}
	for _, link := range links {
		u, _ := url.Parse(link)
		q, name := u.Query(), u.Fragment
		ob, err := Parse(link, "proxy")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		j, _ := json.Marshal(ob)
		var c conf.OutboundDetourConfig
		strict(t, name, j, &c)
		strict(t, name, *c.Settings, new(conf.VLessOutboundConfig))
		if x := c.StreamSetting.XHTTPSettings; x != nil && x.Extra != nil {
			strict(t, name, x.Extra, new(conf.SplitHTTPConfig))
		}
		if fm := c.StreamSetting.FinalMask; fm != nil {
			for _, m := range fm.Tcp {
				if m.Type != "header-custom" {
					t.Errorf("%s: unexpected mask %q", name, m.Type)
				}
				strict(t, name, *m.Settings, new(conf.HeaderCustomTCP))
			}
		}

		built, err := c.Build()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		s, _ := creflect.MarshalToJson(built, true)
		var compact bytes.Buffer
		json.Compact(&compact, []byte(s))
		want := []string{fmt.Sprintf(`"vnext":{"address":%q,"port":%s`, u.Hostname(), u.Port())}
		if q.Get("security") == "reality" {
			seen["reality"]++
			pbk, _ := base64.RawURLEncoding.DecodeString(q.Get("pbk"))
			want = append(want, `"publicKey":`+strings.ReplaceAll(fmt.Sprint(pbk), " ", ","))
		}
		if strings.Contains(q.Get("extra"), "downloadSettings") {
			seen["downloadSettings"]++
			want = append(want, `"downloadSettings":{"address":"abcdefghij-203011310-direct.example.com","port":8880`)
		}
		if q.Has("fm") {
			seen["finalmask"]++
			want = append(want, `"tcpmasks":[{"_TypedMessage_":"xray.transport.internet.finalmask.header.custom.TCPConfig"`)
		}
		for _, w := range want {
			if !strings.Contains(compact.String(), w) {
				t.Errorf("%s: the built outbound lacks %s", name, w)
			}
		}
	}
	if fmt.Sprint(seen) != "map[downloadSettings:2 finalmask:1 reality:2]" {
		t.Errorf("checked %v", seen)
	}
}

// The XDNS link has kcp and a udp mask, which the fixture links lack. xray
// drops keys it doesn't know without an error, so the decode is strict.
func TestParseXDNS(t *testing.T) {
	r, err := config.Build(config.Input{Env: env.Env{"IDENTIFIER": "abcdefghij", "XRAY_INBOUNDS": "vless-xdns-direct"},
		ServerIP: "203.0.113.10", Domain: "example.com", XDNSName: "c.example.com", HostIP: "203.0.113.10"})
	if err != nil || len(r.Links) != 1 {
		t.Fatalf("got %v, %v; want one link", r, err)
	}
	ob, err := Parse(r.Links[0], "proxy")
	if err != nil {
		t.Fatal(err)
	}
	j, _ := json.Marshal(ob)
	var c conf.OutboundDetourConfig
	strict(t, "outbound", j, &c)
	k, _ := json.Marshal(ob["streamSettings"].(map[string]any)["kcpSettings"])
	if strict(t, "kcp", k, new(conf.KCPConfig)); string(k) != `{"mtu":131,"tti":200}` {
		t.Errorf("kcp %s", k)
	}
	fm := c.StreamSetting.FinalMask
	if fm == nil || len(fm.Udp) != 1 || fm.Udp[0].Type != "xdns" {
		t.Fatalf("finalmask in %s", j)
	}
	strict(t, "xdns", *fm.Udp[0].Settings, new(conf.XDNS))
	built, err := c.Build()
	if err != nil {
		t.Fatal(err)
	}
	s, _ := creflect.MarshalToJson(built, true)
	var compact bytes.Buffer
	json.Compact(&compact, []byte(s))
	for _, w := range []string{`"address":"8.8.8.8","port":53`, `"_TypedMessage_":"xray.transport.internet.finalmask.xdns.Config"`} {
		if !strings.Contains(compact.String(), w) {
			t.Errorf("the built outbound lacks %s", w)
		}
	}
}

func TestExposition(t *testing.T) {
	want, err := os.ReadFile("testdata/vpn_config.txt")
	if err != nil {
		t.Fatal(err)
	}
	link := func(name string) string {
		for _, l := range fixtureLinks(t) {
			if strings.HasSuffix(l, "#"+name) {
				return l
			}
		}
		t.Fatalf("no link %s", name)
		return ""
	}
	results := []Result{
		{Link: link("vless-tcp-reality-direct-1"), Delay: 523},
		{Link: link("vless-hu-cdn-1"), Delay: -1},
		{Link: "vless://someid@Example.COM:443#Name%20X", Delay: 87},
	}
	l := Labels{MachineID: "m1", IP: "203.0.113.10", Country: "Q\"\\\nz"}
	if got := Exposition(results, l); got != string(want) {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := Exposition(nil, l); got != "# HELP vpn_config vpn config up(working) or down(not working).\n# TYPE vpn_config gauge\n\n" {
		t.Errorf("no results: got %q", got)
	}
}
