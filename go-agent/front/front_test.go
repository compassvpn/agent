package front

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	_ "github.com/caddy-dns/cloudflare"
	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	"github.com/compassvpn/agent/config"
	"github.com/compassvpn/agent/env"
)

const direct = "abcdefghij-203011310-direct.example.com"

// input fronts the routes config builds for the golden env.
func input(t *testing.T) Input {
	r, err := config.Build(config.Input{Env: env.Env{
		"IDENTIFIER":    "abcdefghij",
		"CF_API_TOKEN":  "fake-token",
		"CF_ZONE_ID":    "fake-zone",
		"NGINX_PATH":    "compass",
		"XRAY_INBOUNDS": "vless-hu-direct,vless-hu-cdn,vless-hu-tls-cdn:2,vless-xhttp-quic-direct,vless-xhttp-tls-cdn,vless-xhttp-direct,vless-xhttp-cdn",
	}, ServerIP: "203.0.113.10", Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	// the cloudflare module checks the token's shape
	return Input{Routes: r.Routes, Direct: direct, Fake: "www.divar.ir", CFToken: strings.Repeat("0123456789", 4)}
}

func TestCaddyLoads(t *testing.T) {
	b, err := Build(input(t))
	if err != nil {
		t.Fatal(err)
	}
	// Caddy reads XDG_DATA_HOME into DefaultStorage when it loads, so move
	// that too.
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	caddy.DefaultStorage.Path = caddy.AppDataDir()
	var cfg caddy.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if err := caddy.Validate(&cfg); err != nil {
		t.Fatal(err)
	}
}

func TestBuild(t *testing.T) {
	in := input(t)
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	json.Unmarshal(b, &c)
	at := func(v any, path ...any) any {
		for _, p := range path {
			if s, ok := p.(string); ok {
				v = v.(map[string]any)[s]
			} else {
				v = v.([]any)[p.(int)]
			}
		}
		return v
	}
	if at(c, "admin", "disabled") != true || at(c, "admin", "config", "persist") != false || at(c, "logging", "logs", "default", "level") != "WARN" ||
		at(c, "logging", "logs", "proxy", "include", 0) != "http.handlers.reverse_proxy" || at(c, "logging", "logs", "proxy", "level") != "ERROR" || c["storage"] != nil {
		t.Error("admin, logging or storage")
	}
	issuer := at(c, "apps", "tls", "automation", "policies", 0, "issuers", 0).(map[string]any)
	if issuer["ca"] != "https://acme-v02.api.letsencrypt.org/directory" || at(issuer, "challenges", "dns", "provider", "api_token") != in.CFToken || issuer["email"] != nil ||
		at(c, "apps", "tls", "certificates", "automate", 0) != direct {
		t.Errorf("certificate automation: %v", issuer)
	}

	servers := at(c, "apps", "http", "servers").(map[string]any)
	var names []string
	for name := range servers {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"fallback2087", "s2053", "s8080", "s8443", "s8880"}; !slices.Equal(names, want) {
		t.Fatalf("servers %v", names)
	}
	if at(servers, "fallback2087", "listen", 0) != "unix/@fallback-2087" {
		t.Error("fallback socket")
	}
	for name, s := range servers {
		routes := at(s, "routes").([]any)
		if at(routes[len(routes)-1], "handle", 0, "upstreams", 0, "dial") != "www.divar.ir:443" ||
			at(routes[len(routes)-1], "handle", 0, "headers", "request", "set", "Host", 0) != "www.divar.ir" {
			t.Errorf("%s: the last route isn't the decoy", name)
		}
	}
	// every route reaches its socket on its port, with the right client address
	if len(in.Routes) != 8 {
		t.Fatalf("%d routes", len(in.Routes))
	}
	for _, r := range in.Routes {
		found := false
		for _, v := range at(servers, "s"+strconv.Itoa(r.Port), "routes").([]any) {
			if at(v, "handle", 0, "handler") != "reverse_proxy" || at(v, "handle", 0, "upstreams", 0, "dial") != "unix/@"+r.Socket {
				continue
			}
			found = true
			xff := at(v, "handle", 0, "headers", "request", "set", "X-Forwarded-For", 0)
			if strings.Contains(r.Path, "/cdn/") != (xff == "{http.vars.client_ip}") || at(v, "match", 0, "path", 0) != r.Path {
				t.Errorf("%s: path %v, X-Forwarded-For %v", r.Socket, at(v, "match", 0, "path"), xff)
			}
		}
		if !found {
			t.Errorf("no route to %s on %d", r.Socket, r.Port)
		}
	}

	dbg := input(t)
	dbg.Debug = true
	if b, _ := Build(dbg); strings.Count(string(b), `"level": "DEBUG"`) != 2 {
		t.Error("DEBUG doesn't turn on every Caddy log")
	}
	if _, err := Build(Input{Direct: direct}); err == nil {
		t.Error("no error without FAKE_WEBSITE")
	}
}

func TestCertFiles(t *testing.T) {
	dir := "/var/lib/compassvpn/caddy/certificates/acme-v02.api.letsencrypt.org-directory/d.example.com/d.example.com"
	if crt, key := CertFiles(env.CaddyDir, "d.example.com"); crt != dir+".crt" || key != dir+".key" {
		t.Errorf("%s %s", crt, key)
	}
}
