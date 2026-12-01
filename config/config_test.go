package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compassvpn/agent/env"
)

// genEnv is the env that testdata/ pins.
var genEnv = env.Env{
	"IDENTIFIER":         "abcdefghij",
	"CF_API_TOKEN":       "fake-token",
	"CF_ZONE_ID":         "fake-zone",
	"CF_CLEAN_IP_DOMAIN": "npmjs.com",
	"PROXY_PATH":         "compass",
	"FAKE_WEBSITE":       "www.divar.ir",
	"XRAY_OUTBOUND":      "direct",
	"CUSTOM_DNS":         "controld",
	"ANTI_ABUSE":         "false",
	"XRAY_INBOUNDS": "vless-hu-direct,vless-hu-cdn,vless-tcp-tls-direct,vless-tcp-reality-direct," +
		"vless-xhttp-reality-direct,vless-hu-tls-direct,vless-hu-tls-cdn:2,vless-xhttp-quic-direct," +
		"vless-xhttp-quic-cdn,vless-xhttp-tls-direct,vless-xhttp-tls-cdn:2,vless-xhttp-direct," +
		"vless-xhttp-cdn:2,vless-raw-http-direct",
}

// build must give exactly the xray config and client links in testdata/.
func TestGolden(t *testing.T) {
	r, err := build(Input{Env: genEnv, ServerIP: "203.0.113.10", Domain: "example.com", CertFile: "direct.crt", KeyFile: "direct.key"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := canon(t, r.Xray), canon(t, readJSON(t, "xray_config.json")); got != want {
		t.Errorf("xray config differs from testdata/xray_config.json: %s", diff(got, want))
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
