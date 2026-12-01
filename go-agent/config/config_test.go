package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"

	"github.com/compassvpn/agent/env"
)

// genEnv is the env that made testdata/ with ../xray-config/config.py (network,
// acme.sh and openssl stubbed out).
var genEnv = env.Env{
	"IDENTIFIER":         "abcdefghij",
	"SERVER_IP":          "203.0.113.10",
	"CF_API_TOKEN":       "fake-token",
	"CF_ZONE_ID":         "fake-zone",
	"CF_CLEAN_IP_DOMAIN": "npmjs.com",
	"NGINX_PATH":         "compass",
	"FAKE_WEBSITE":       "www.divar.ir",
	"XRAY_OUTBOUND":      "direct",
	"CUSTOM_DNS":         "controld",
	"ANTI_ABUSE":         "false",
	"SSL_PROVIDER":       "letsencrypt",
	"XRAY_INBOUNDS": "vless-hu-direct,vless-hu-cdn,vless-tcp-tls-direct,vless-tcp-reality-direct," +
		"vless-xhttp-reality-direct,vless-hu-tls-direct,vless-hu-tls-cdn:2,vless-xhttp-quic-direct," +
		"vless-xhttp-quic-cdn,vless-xhttp-tls-direct,vless-xhttp-tls-cdn:2,vless-xhttp-direct," +
		"vless-xhttp-cdn:2,vless-raw-http-direct",
}

// The routes for genEnv, in xray's inbound order.
var genRoutes = []Route{
	{8080, "hu", "/compass/nontls/cdn/1", "vless-hu-cdn-1"},
	{2053, "hu", "/compass/tls/cdn/1", "vless-hu-tls-cdn-1"},
	{2053, "hu", "/compass/tls/cdn/2", "vless-hu-tls-cdn-2"},
	{8443, "xhttp_grpc", "/compass/quic/cdn/1", "vless-xhttp-quic-cdn-1"},
	{8443, "xhttp_grpc", "/compass/tls/cdn/1", "vless-xhttp-tls-cdn-1"},
	{8443, "xhttp_grpc", "/compass/tls/cdn/2", "vless-xhttp-tls-cdn-2"},
	{8880, "xhttp", "/compass/nontls/cdn/1", "vless-xhttp-cdn-1"},
	{8880, "xhttp", "/compass/nontls/cdn/2", "vless-xhttp-cdn-2"},
	{8080, "hu", "/compass/nontls/direct/1", "vless-hu-direct-1"},
	{2053, "hu", "/compass/tls/direct/1", "vless-hu-tls-direct-1"},
	{8443, "xhttp_grpc", "/compass/quic/direct/1", "vless-xhttp-quic-direct-1"},
	{8443, "xhttp_grpc", "/compass/tls/direct/1", "vless-xhttp-tls-direct-1"},
	{8880, "xhttp", "/compass/nontls/direct/1", "vless-xhttp-direct-1"},
}

func input(t *testing.T, e env.Env) Input {
	crt, key := testCert(t, time.Now().Add(60*24*time.Hour))
	return Input{Env: e, ServerIP: "203.0.113.10", Domain: "example.com", CertFile: crt, KeyFile: key}
}

// The Python-equivalent build must give exactly what config.py gave.
func TestGolden(t *testing.T) {
	r, _, err := build(Input{Env: genEnv, ServerIP: "203.0.113.10", Domain: "example.com"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := canon(t, r.Xray), canon(t, readJSON(t, "xray_config.json")); got != want {
		t.Errorf("xray config differs from config.py's: %s", diff(got, want))
	}
	want := goldenLinks(t)
	if len(r.Links) != len(want) {
		t.Fatalf("got %d links, want %d", len(r.Links), len(want))
	}
	for i := range want {
		if r.Links[i] != want[i] {
			t.Errorf("link %d:\n got  %s\n want %s", i, r.Links[i], want[i])
		}
	}
}

// The fixture covers only Chrome 158, and the major gets bumped by hand.
// These come from config.py's _sec_ch_ua.
func TestSecCHUA(t *testing.T) {
	for v, want := range map[int]string{
		155: `"Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24"`,
		156: `"Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156"`,
		157: `"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"`,
		158: `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`,
		159: `"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"`,
		160: `"Chromium";v="160", "Google Chrome";v="160", "Not)A;Brand";v="99"`,
		161: `"Google Chrome";v="161", "Chromium";v="161", "Not;A=Brand";v="24"`,
		162: `"Not=A?Brand";v="8", "Chromium";v="162", "Google Chrome";v="162"`,
		163: `"Not?A_Brand";v="99", "Google Chrome";v="163", "Chromium";v="163"`,
	} {
		if got := secCHUA(v); got != want {
			t.Errorf("%d: %s, want %s", v, got, want)
		}
	}
}

// The values filled into inbounds.json must be config.py's, keys included.
func TestTemplateVars(t *testing.T) {
	sub, direct := Names(env.Env{"IDENTIFIER": "ABCdefghij"}, "203.0.113.10", "example.com")
	vars := templateVars(Input{Env: genEnv, ServerIP: "203.0.113.10"}, "abcdefghij", sub, direct, "")
	for k, v := range readJSON(t, "meta.json").(map[string]any) {
		if vars[k] != v {
			t.Errorf("%s = %q, want %q", k, vars[k], v)
		}
	}
}

// Build is the golden config with only the one-host changes.
func TestBuild(t *testing.T) {
	in := input(t, genEnv)
	r, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	want := readJSON(t, "xray_config.json").(map[string]any)
	delete(want, "_cert_serial")
	want["log"].(map[string]any)["error"] = ""
	for _, v := range want["inbounds"].([]any) {
		ib := v.(map[string]any)
		switch tag := ib["tag"].(string); {
		case tag == "doko":
			ib["listen"] = "127.0.0.1"
		case tag == "vless-tcp-tls-direct-1":
			ib["settings"].(map[string]any)["fallbacks"] = []any{map[string]any{"dest": "@fallback-2087", "xver": 1}}
			c := ib["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["certificates"].([]any)[0].(map[string]any)
			c["certificateFile"], c["keyFile"] = in.CertFile, in.KeyFile
		case slices.ContainsFunc(genRoutes, func(r Route) bool { return r.Socket == tag }):
			ib["listen"] = "@" + tag
			delete(ib, "port")
		}
	}
	if got, want := canon(t, r.Xray), canon(t, want); got != want {
		t.Errorf("adapted config: %s", diff(got, want))
	}
	if !slices.Equal(r.Links, goldenLinks(t)) {
		t.Error("links differ from config.py's")
	}
	if !slices.Equal(r.Routes, genRoutes) {
		t.Errorf("routes:\n got  %v\n want %v", r.Routes, genRoutes)
	}
	if r.Subdomain != "abcdefghij-203011310.example.com" || r.DirectSubdomain != "abcdefghij-203011310-direct.example.com" {
		t.Errorf("names %q %q", r.Subdomain, r.DirectSubdomain)
	}
}

// Replicas 2+ were nginx's generated locations; they must be routes now, on
// the same port, with the same path and kind.
func TestRoutesMatchNginx(t *testing.T) {
	r, err := Build(input(t, genEnv))
	if err != nil {
		t.Fatal(err)
	}
	loc := regexp.MustCompile(`location =? ?(\S+) \{`)
	n := 0
	for port, blocks := range readJSON(t, "nginx_locations.json").(map[string]any) {
		if port == "upstreams" {
			continue
		}
		for _, block := range strings.Split(blocks.(string), "\n\n") {
			kind := map[bool]string{true: "hu"}[strings.Contains(block, "proxy_pass http://xray:")]
			if strings.Contains(block, "grpc_pass") {
				kind = "xhttp_grpc"
			} else if strings.Contains(block, "proxy_pass http://xray_") {
				kind = "xhttp"
			}
			want := Route{Port: atoi(t, port), Kind: kind, Path: loc.FindStringSubmatch(block)[1]}
			if !slices.ContainsFunc(r.Routes, func(r Route) bool { r.Socket = ""; return r == want }) {
				t.Errorf("no route for nginx's %+v", want)
			}
			n++
		}
	}
	if n != 3 {
		t.Errorf("checked %d nginx locations, want 3", n)
	}
}

func TestNoCert(t *testing.T) {
	expired := input(t, genEnv)
	expired.CertFile, expired.KeyFile = testCert(t, time.Now().Add(-time.Hour))
	missing := input(t, genEnv)
	missing.KeyFile += ".gone"
	for name, in := range map[string]Input{"expired": expired, "missing": missing} {
		r, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		if tagged(r, "vless-tcp-tls-direct-1") != nil || len(r.Links) != 16 || strings.Contains(strings.Join(r.Links, " "), ":2087?") {
			t.Errorf("%s cert: the 2087 inbound or its link is still there", name)
		}
	}
}

func TestEnvSettings(t *testing.T) {
	for _, c := range []struct {
		set   env.Env
		dns   string // "" for no dns section
		ports bool   // block-ports rule
	}{
		{env.Env{"CUSTOM_DNS": "default"}, "", false},
		{env.Env{"CUSTOM_DNS": "cf"}, cfDNS, false},
		{env.Env{"CUSTOM_DNS": "1.1.1.1"}, "1.1.1.1", false},
		{env.Env{"CUSTOM_DNS": "quic+local://dns.adguard-dns.com"}, "quic+local://dns.adguard-dns.com", false},
		{env.Env{"CUSTOM_DNS": "dns.google"}, "", false},
		{env.Env{"CUSTOM_DNS": "cf", "ANTI_ABUSE": "true"}, controldDNS, true},
		{env.Env{"CUSTOM_DNS": "1.1.1.1", "ANTI_ABUSE": "true"}, "1.1.1.1", true},
	} {
		e := maps.Clone(genEnv)
		maps.Copy(e, c.set)
		r, err := Build(input(t, e))
		if err != nil {
			t.Fatal(err)
		}
		dns := ""
		if d, ok := r.Xray["dns"].(dict); ok {
			dns = d["servers"].(list)[0].(string)
		}
		ports := strings.Contains(canon(t, r.Xray["routing"]), abusePorts)
		if dns != c.dns || ports != c.ports {
			t.Errorf("%v: dns %q block-ports %v, want %q %v", c.set, dns, ports, c.dns, c.ports)
		}
	}

	// replica counts: no replicas for port-bound inbounds, :0 drops one, junk means 1
	e := maps.Clone(genEnv)
	e["XRAY_INBOUNDS"] = "vless-tcp-reality-direct:3, vless-hu-cdn:0,vless-hu-direct:+2,vless-xhttp-cdn:2,bogus"
	r, err := Build(input(t, e))
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, ib := range r.Xray["inbounds"].(list) {
		tags = append(tags, ib.(dict)["tag"].(string))
	}
	if want := []string{"doko", "vless-xhttp-cdn-1", "vless-xhttp-cdn-2", "vless-hu-direct-1", "vless-tcp-reality-direct-1"}; !slices.Equal(tags, want) {
		t.Errorf("tags %v, want %v", tags, want)
	}

	// no Cloudflare: no cdn inbounds and no cdn links
	in := input(t, e)
	delete(in.Env, "CF_API_TOKEN")
	in.Domain = ""
	if r, err = Build(in); err != nil {
		t.Fatal(err)
	}
	if tagged(r, "vless-xhttp-cdn-1") != nil || len(r.Links) != 2 {
		t.Errorf("without Cloudflare: %d links, cdn inbound %v", len(r.Links), tagged(r, "vless-xhttp-cdn-1"))
	}

	if _, err := Build(Input{Env: env.Env{}}); err == nil {
		t.Error("no error without IDENTIFIER")
	}
}

func TestWarp(t *testing.T) {
	// config.py numbers the tunnels in its configured order, not xray's
	var tags list
	for _, ib := range readJSON(t, "configured_inbounds.json").([]any) {
		tags = append(tags, ib.(map[string]any)["inbound"].(map[string]any)["tag"])
	}
	direct := adapted(t)
	blockRules := direct["routing"].(dict)["rules"].(list)
	for _, mode := range []string{"warp", "warp-selective"} {
		e := maps.Clone(genEnv)
		e["XRAY_OUTBOUND"] = mode
		e["WARP_DOMAINS"] = "geosite:spotify, gemini.google.com,"
		in := input(t, e)
		asked := 0
		in.Warps = func(n int) ([]Warp, error) {
			asked = n
			return fakeWarps(n), nil
		}
		r, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		var wantRules, wantOut list
		if mode == "warp" {
			for i, tag := range tags {
				wantRules = append(wantRules, dict{"inboundTag": list{tag}, "outboundTag": fmt.Sprintf("warp%d", i)})
				wantOut = append(wantOut, fmt.Sprintf("warp%d", i))
			}
			wantOut = append(wantOut, "direct")
		} else {
			wantRules = list{dict{"inboundTag": tags, "domain": list{"geosite:spotify", "gemini.google.com"}, "outboundTag": "warp0"}}
			wantOut = list{"direct", "warp0"}
		}
		// the block rules first, so they still win
		wantRules = append(slices.Clone(blockRules), wantRules...)
		if got, want := canon(t, r.Xray["routing"].(dict)["rules"]), canon(t, wantRules); got != want {
			t.Errorf("%s rules: %s", mode, diff(got, want))
		}
		var out list
		for _, o := range r.Xray["outbounds"].(list) {
			out = append(out, o.(dict)["tag"])
		}
		if len(out) != len(wantOut)+7 || !reflect.DeepEqual(out[:len(wantOut)], wantOut) {
			t.Errorf("%s outbounds: %v", mode, out)
		}
		if asked != len(wantOut)-1 {
			t.Errorf("%s: asked for %d WARP accounts, want %d", mode, asked, len(wantOut)-1)
		}

		// xray must read every setting, since it drops keys it doesn't know
		for i, w := range fakeWarps(asked) {
			ob := outbound(t, tagged(r, fmt.Sprintf("warp%d", i)))
			m, err := ob.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			dev := m.(*wireguard.DeviceConfig)
			if m, err = ob.SenderSettings.GetInstance(); err != nil {
				t.Fatal(err)
			}
			sender := m.(*proxyman.SenderConfig)
			key, _ := base64.StdEncoding.DecodeString(w.PrivateKey)
			p := dev.Peers[0]
			if dev.SecretKey != fmt.Sprintf("%x", key) || !slices.Equal(dev.Endpoint, w.Addresses) || dev.Mtu != 1280 ||
				!dev.NoKernelTun || !dev.IsClient || len(dev.Peers) != 1 || p.Endpoint != "engage.cloudflareclient.com:2408" ||
				!slices.Equal(p.AllowedIps, []string{"0.0.0.0/0", "::/0"}) || p.PublicKey == "" ||
				fmt.Sprint(dev.Reserved) != fmt.Sprint(w.Reserved) {
				t.Errorf("warp%d settings: %v", i, dev)
			}
			if sender.TargetStrategy != internet.DomainStrategy_FORCE_IP4 ||
				sender.StreamSettings.SocketSettings.DomainStrategy != internet.DomainStrategy_FORCE_IP4 {
				t.Errorf("warp%d isn't IPv4 only: %v", i, sender)
			}
		}
	}

	// direct only: selective without domains, too few accounts, a failed registration
	for _, c := range []struct {
		mode  string
		warps func(int) ([]Warp, error)
	}{
		{"warp-selective", func(int) ([]Warp, error) { t.Error("asked for WARP without WARP_DOMAINS"); return nil, nil }},
		{"warp", func(n int) ([]Warp, error) { return fakeWarps(n - 1), nil }},
		{"warp", func(int) ([]Warp, error) { return nil, errors.New("no network") }},
	} {
		e := maps.Clone(genEnv)
		e["XRAY_OUTBOUND"] = c.mode
		in := input(t, e)
		in.Warps = c.warps
		r, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"routing", "outbounds"} {
			if got, want := canon(t, r.Xray[k]), canon(t, direct[k]); got != want {
				t.Errorf("%s fallback, %s: %s", c.mode, k, diff(got, want))
			}
		}
	}
}

// xray must accept every adapted inbound and outbound. The whole config
// would need the geo files.
func TestXrayAccepts(t *testing.T) {
	for _, v := range adapted(t)["inbounds"].(list) {
		var c conf.InboundDetourConfig
		b, _ := json.Marshal(v)
		if err := json.Unmarshal(b, &c); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Build(); err != nil {
			t.Errorf("inbound %s: %v", c.Tag, err)
		}
	}
	for _, v := range adapted(t)["outbounds"].(list) {
		outbound(t, v)
	}
	var d conf.DNSConfig
	b, _ := json.Marshal(adapted(t)["dns"])
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Build(); err != nil {
		t.Error(err)
	}
}

// vless-xdns-direct binds UDP 53 on the host's IPv4 with the server mask, and
// its link carries the client mask, the first resolver and the client mtu.
// Without a tunnel name or a udp resolver it's left out.
func TestXDNS(t *testing.T) {
	if got := xdnsClientMTU("c.compassvpn.org"); got != 129 {
		t.Errorf("client mtu %d, want 129", got)
	}
	if got := parseResolvers(" 1.1.1.1, udp://9.9.9.9:5353,tcp://8.8.8.8:53,[2001:db8::1],"); !slices.Equal(got, []string{"udp://1.1.1.1:53", "udp://9.9.9.9:5353", "udp://[2001:db8::1]:53"}) {
		t.Errorf("resolvers %q", got)
	}

	e := maps.Clone(genEnv)
	e["XRAY_INBOUNDS"] = "vless-hu-direct,vless-xdns-direct:2"
	if !Enabled(e, "vless-xdns-direct") || Enabled(e, "vless-raw-http-direct") {
		t.Error("Enabled reads XRAY_INBOUNDS wrong")
	}
	in := input(t, e)
	in.XDNSName, in.HostIP = "c.example.com", "198.51.100.7"
	r, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	ib := tagged(r, "vless-xdns-direct-1")
	if ib == nil || tagged(r, "vless-xdns-direct-2") != nil {
		t.Fatal("want one XDNS inbound and no replica")
	}
	if ib["listen"] != "198.51.100.7" || ib["port"] != 53.0 {
		t.Errorf("listens on %v:%v", ib["listen"], ib["port"])
	}
	var mask any
	json.Unmarshal([]byte(`{"udp":[{"type":"xdns","settings":{"domains":[{"names":["c.example.com"],"types":[16],"edns0":1232}]}}]}`), &mask)
	if got, want := canon(t, ib["streamSettings"].(dict)["finalmask"]), canon(t, mask); got != want {
		t.Errorf("server mask: %s", diff(got, want))
	}
	var c conf.InboundDetourConfig
	b, _ := json.Marshal(ib)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Build(); err != nil {
		t.Errorf("xray rejects the inbound: %v", err)
	}

	link := r.Links[len(r.Links)-1]
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	fm := `{"udp":[{"type":"xdns","settings":{"domains":[{"names":["c.example.com"],"edns0":1232}],"resolvers":[{"addrs":["udp://8.8.8.8:53","udp://1.1.1.1:53"]}]}}]}`
	if u.Host != "8.8.8.8:53" || u.Fragment != "vless-xdns-direct-1" || q.Get("type") != "kcp" || q.Get("security") != "none" ||
		q.Get("mtu") != "131" || q.Get("kcp_mtu") != "131" || q.Get("tti") != "200" || q.Get("kcp_tti") != "200" ||
		q.Get("encryption") != templateVars(in, "abcdefghij", "", "", "")["vless_enc_encryption"] || q.Get("fm") != fm {
		t.Errorf("link %s", link)
	}

	for name, e2 := range map[string]env.Env{"no name": e, "no udp resolver": maps.Clone(e)} {
		in := input(t, e2)
		if name == "no udp resolver" {
			e2["XDNS_RESOLVERS"] = "tcp://8.8.8.8:53"
			in.XDNSName = "c.example.com"
		}
		r, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		if tagged(r, "vless-xdns-direct-1") != nil || strings.Contains(strings.Join(r.Links, " "), "xdns") {
			t.Errorf("%s: XDNS is still there", name)
		}
	}
}

// adapted is Build's xray config for genEnv.
func adapted(t *testing.T) dict {
	r, err := Build(input(t, genEnv))
	if err != nil {
		t.Fatal(err)
	}
	return r.Xray
}

func outbound(t *testing.T, v any) *core.OutboundHandlerConfig {
	var c conf.OutboundDetourConfig
	b, _ := json.Marshal(v)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	ob, err := c.Build()
	if err != nil {
		t.Fatalf("outbound %s: %v", c.Tag, err)
	}
	return ob
}

func tagged(r *Result, tag string) dict {
	for _, k := range []string{"inbounds", "outbounds"} {
		for _, v := range r.Xray[k].(list) {
			if v.(dict)["tag"] == tag {
				return v.(dict)
			}
		}
	}
	return nil
}

// fakeWarps makes n accounts with valid keys; the second one has no reserved bytes.
func fakeWarps(n int) []Warp {
	key := func(s string) string { k := sha256.Sum256([]byte(s)); return base64.StdEncoding.EncodeToString(k[:]) }
	ws := make([]Warp, n)
	for i := range ws {
		ws[i] = Warp{
			Addresses:  []string{fmt.Sprintf("172.16.0.%d/32", i+2), "2606:4700:110:8a36::1/128"},
			PrivateKey: key(fmt.Sprint("private", i)),
			PeerKey:    "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
			Reserved:   []int{i, 2, 3},
		}
		if i == 1 {
			ws[i].Reserved = nil
		}
	}
	return ws
}

// testCert writes a self-signed certificate that expires at notAfter.
func testCert(t *testing.T, notAfter time.Time) (crt, key string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter, DNSNames: []string{"test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	dir := t.TempDir()
	crt, key = filepath.Join(dir, "test.crt"), filepath.Join(dir, "test.key")
	os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600)
	return crt, key
}

func readJSON(t *testing.T, name string) any {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func goldenLinks(t *testing.T) []string {
	b, err := os.ReadFile(filepath.Join("testdata", "links.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(b)) // links have no spaces
}

// canon is v as indented JSON with sorted keys, so equal configs compare equal.
func canon(t *testing.T, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var x any
	json.Unmarshal(b, &x)
	b, _ = json.MarshalIndent(x, "", " ")
	return string(b)
}

// diff shows where got and want first part.
func diff(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := range min(len(g), len(w)) {
		if g[i] != w[i] {
			return fmt.Sprintf("after\n%s\n got  %s\n want %s", strings.Join(w[max(0, i-6):i], "\n"), g[i], w[i])
		}
	}
	return fmt.Sprintf("got %d lines, want %d", len(g), len(w))
}

func atoi(t *testing.T, s string) int {
	var n int
	if _, err := fmt.Sscan(s, &n); err != nil {
		t.Fatal(err)
	}
	return n
}
