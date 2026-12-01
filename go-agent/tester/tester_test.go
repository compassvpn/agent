package tester

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/compassvpn/agent/config"
	"github.com/compassvpn/agent/env"
	"github.com/compassvpn/agent/logx"
	creflect "github.com/xtls/xray-core/common/reflect"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// TestMain lets the test binary stand in for `compassvpn-agent xray run -c
// <file>`, so Run's tests start a real xray child.
func TestMain(m *testing.M) {
	if len(os.Args) == 5 && os.Args[1] == "xray" && os.Args[2] == "run" {
		f, err := os.Open(os.Args[4])
		if err == nil {
			defer f.Close()
			_, err = startXray(f)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ctx, _ := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		<-ctx.Done()
		return
	}
	os.Exit(m.Run())
}

func startXray(r io.Reader) (*core.Instance, error) {
	cfg, err := core.LoadConfig("json", r)
	if err != nil {
		return nil, err
	}
	inst, err := core.New(cfg)
	if err != nil {
		return nil, err
	}
	return inst, inst.Start()
}

// fixtureLinks reads the links config.py built for the golden env.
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

func TestParseErrors(t *testing.T) {
	for link, want := range map[string]string{
		"vmess://e30=#x":                             "not a vless link",
		"vless://id@host#x":                          "bad port",
		"vless://id@host:443?type=grpc#x":            "unsupported type",
		"vless://id@host:443?security=xtls#x":        "unsupported security",
		"vless://id@host:443?type=xhttp&extra=%7B#x": "extra is not valid JSON",
		"vless://id@host:443?fm=nope#x":              "fm is not valid JSON",
	} {
		if _, err := Parse(link, "t"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", link, err, want)
		}
	}
}

func TestTestConfig(t *testing.T) {
	links := append(fixtureLinks(t), "vmess://e30=#not-vless")
	ports := make([]int, len(links))
	for i := range ports {
		ports[i] = 20000 + i
	}
	cfg, errs := testConfig(links, ports)
	last := len(links) - 1
	for i, err := range errs {
		if (err != nil) != (i == last) {
			t.Errorf("link %d: error %v", i, err)
		}
	}
	if got := fmt.Sprint(cfg["log"]); got != "map[access:none loglevel:warning]" {
		t.Errorf("log %s", got)
	}
	logx.SetDebug(true)
	dbg, _ := testConfig(links, ports)
	logx.SetDebug(false)
	if got := fmt.Sprint(dbg["log"]); got != "map[loglevel:debug]" {
		t.Errorf("debug log %s", got)
	}
	in, out := cfg["inbounds"].([]any), cfg["outbounds"].([]any)
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	if len(in) != last || len(out) != last || len(rules) != last {
		t.Fatalf("got %d inbounds, %d outbounds and %d rules, want %d each", len(in), len(out), len(rules), last)
	}
	for i := range last {
		id := strconv.Itoa(i)
		want := map[string]any{"tag": "in" + id, "listen": "127.0.0.1", "port": 20000 + i, "protocol": "socks"}
		if fmt.Sprint(in[i]) != fmt.Sprint(want) {
			t.Errorf("inbound %d: %v", i, in[i])
		}
		if tag := out[i].(map[string]any)["tag"]; tag != "out"+id {
			t.Errorf("outbound %d: tag %v", i, tag)
		}
		want = map[string]any{"inboundTag": []string{"in" + id}, "outboundTag": "out" + id}
		if fmt.Sprint(rules[i]) != fmt.Sprint(want) {
			t.Errorf("rule %d: %v", i, rules[i])
		}
	}

	// xray accepts the whole config, the way `xray run` loads it.
	b, _ := json.Marshal(cfg)
	if _, err := core.LoadConfig("json", bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
}

// TestRun tests links against a local xray server, with the test binary as
// the xray child and a local page in place of cloudflare.com.
func TestRun(t *testing.T) {
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "fl=1\nh=cloudflare.com\n")
	}))
	defer page.Close()
	defer func(u string) { traceURL = u }(traceURL)
	traceURL = page.URL + "/cdn-cgi/trace"

	ports, err := freePorts(4) // three server inbounds and a closed port
	if err != nil {
		t.Fatal(err)
	}
	const id = "0b6a1e3c-5d2f-4b8a-9c7e-1f2a3b4c5d6e"
	inbound := func(port int, stream string) string {
		return fmt.Sprintf(`{"listen": "127.0.0.1", "port": %d, "protocol": "vless",
			"settings": {"clients": [{"id": %q}], "decryption": "none"}, "streamSettings": %s}`, port, id, stream)
	}
	server, err := startXray(strings.NewReader(`{"log": {"loglevel": "warning", "access": "none"}, "inbounds": [` +
		inbound(ports[0], `{"network": "tcp"}`) + "," +
		inbound(ports[1], `{"network": "xhttp", "xhttpSettings": {"path": "/x"}}`) + "," +
		inbound(ports[2], `{"network": "httpupgrade", "httpupgradeSettings": {"path": "/hu"}}`) +
		`], "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1"]}]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	links := []string{
		fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=none#tcp", id, ports[0]),
		fmt.Sprintf("vless://%s@127.0.0.1:%d?type=xhttp&mode=auto&path=%%2Fx&security=none#xhttp", id, ports[1]),
		fmt.Sprintf("vless://%s@127.0.0.1:%d?type=httpupgrade&path=%%2Fhu&security=none#hu", id, ports[2]),
		fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=none#closed", id, ports[3]),
		"vmess://e30=#not-vless",
	}
	got := Run(context.Background(), os.Args[0], links, t.TempDir())
	if len(got) != len(links) {
		t.Fatalf("got %d results", len(got))
	}
	for i, r := range got {
		_, name, _ := strings.Cut(links[i], "#")
		if r.Link != links[i] || r.Name != name || (r.Delay >= 0) != (i < 3) {
			t.Errorf("result %d: %+v", i, r)
		}
	}
	t.Log(got)
}

// TestRunBadConfig checks that a test xray that won't start fails every link.
func TestRunBadConfig(t *testing.T) {
	lastStartErr = ""
	got := Run(context.Background(), os.Args[0],
		[]string{"vless://id@127.0.0.1:1?security=reality&pbk=bad#bad"}, t.TempDir())
	if len(got) != 1 || got[0].Delay != -1 || got[0].Name != "bad" || !strings.Contains(lastStartErr, "REALITY") {
		t.Errorf("got %+v, start error %q", got, lastStartErr)
	}
}

func TestGetStatus(t *testing.T) {
	defer func(u string) { traceURL = u }(traceURL)
	for code, ok := range map[int]bool{200: true, 204: true, 403: false, 503: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		traceURL = srv.URL
		ms, err := get(context.Background(), &http.Client{Transport: &http.Transport{Proxy: nil}})
		if (err == nil) != ok || (ok && ms < 0) {
			t.Errorf("HTTP %d: got %d, %v", code, ms, err)
		}
		srv.Close()
	}
}

func TestExposition(t *testing.T) {
	want, err := os.ReadFile("testdata/vpn_config.txt") // run.py's output for the same input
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
