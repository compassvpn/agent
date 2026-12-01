package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/compassvpn/agent/env"
)

func TestMainUnit(t *testing.T) {
	// Every setting the SPEC asks for, with the paths env uses.
	for _, line := range []string{
		"Wants=network-online.target",
		"After=network-online.target",
		"StartLimitIntervalSec=0",
		"ExecStartPre=+" + env.Bin + " setup",
		"ExecStart=" + env.Bin + " run",
		"Restart=always",
		"RestartSec=5",
		"TimeoutStopSec=20",
		"LimitNOFILE=1048576",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"StateDirectory=" + filepath.Base(env.StateDir),
		"RuntimeDirectory=" + filepath.Base(env.RunDir),
		"LogsDirectory=" + filepath.Base(env.LogDir),
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN",
		"MemoryHigh=80%",
		"Environment=XDG_DATA_HOME=" + env.StateDir + " XDG_CONFIG_HOME=" + env.StateDir + "/config XDG_CACHE_HOME=" + env.StateDir + "/cache XRAY_LOCATION_ASSET=" + env.AssetDir,
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(mainUnit, "\n"+line+"\n") {
			t.Errorf("main unit lacks %q", line)
		}
	}
	// StartLimitIntervalSec only works in [Unit].
	if strings.Index(mainUnit, "StartLimitIntervalSec") > strings.Index(mainUnit, "[Service]") {
		t.Error("StartLimitIntervalSec is outside [Unit]")
	}
	if !strings.Contains(updateService, "ExecStart="+env.Bin+" update\n") {
		t.Error("update service doesn't run the update command")
	}
}

func TestUnits(t *testing.T) {
	names := func(e env.Env) string {
		var n []string
		for _, name := range unitNames {
			if _, ok := units(e)[name]; ok {
				n = append(n, name)
			}
		}
		return strings.Join(n, " ")
	}
	if got := names(env.Env{"AUTO_UPDATE": "off", "REDEPLOY_INTERVAL": ""}); got != "compassvpn-agent.service" {
		t.Errorf("defaults: %s", got)
	}
	if got := names(env.Env{"AUTO_UPDATE": "on", "REDEPLOY_INTERVAL": "10d"}); got != strings.Join(unitNames, " ") {
		t.Errorf("both on: %s", got)
	}
	if got := names(env.Env{"AUTO_UPDATE": "true", "REDEPLOY_INTERVAL": "10w"}); got != "compassvpn-agent.service compassvpn-agent-update.service compassvpn-agent-update.timer" {
		t.Errorf("update only: %s", got)
	}
	timer := units(env.Env{"REDEPLOY_INTERVAL": "2m"})["compassvpn-agent-redeploy.timer"]
	if !strings.Contains(timer, "\nOnCalendar=*-1/2-1 04:00:00\n") || !strings.Contains(timer, "WantedBy=timers.target") {
		t.Errorf("redeploy timer:\n%s", timer)
	}
	// Every unit file is complete systemd syntax: sections and key=value lines.
	line := regexp.MustCompile(`^(\[[A-Za-z]+\]|[A-Za-z]+=.+|)$`)
	for name, text := range units(env.Env{"AUTO_UPDATE": "on", "REDEPLOY_INTERVAL": "1d"}) {
		for _, l := range strings.Split(text, "\n") {
			if !line.MatchString(l) {
				t.Errorf("%s: bad line %q", name, l)
			}
		}
	}
}

func TestOnCalendar(t *testing.T) {
	for in, want := range map[string]string{
		"10d":                   "*-*-1/10 04:00:00",
		"1d":                    "*-*-1/1 04:00:00",
		"30d":                   "*-*-1/30 04:00:00",
		"31d":                   "*-*-1 04:00:00",
		"45d":                   "*-*-1 04:00:00",
		"1m":                    "*-1/1-1 04:00:00",
		"3m":                    "*-1/3-1 04:00:00",
		"11m":                   "*-1/11-1 04:00:00",
		"12m":                   "*-1-1 04:00:00",
		"24m":                   "*-1-1 04:00:00",
		"010d":                  "*-*-1/10 04:00:00",
		"0d":                    "",
		"0m":                    "",
		"":                      "",
		"10":                    "",
		"d":                     "",
		"10w":                   "",
		"10D":                   "",
		"-1d":                   "",
		"1.5d":                  "",
		"10d ":                  "",
		"10dm":                  "",
		"99999999999999999999d": "",
	} {
		if got := onCalendar(in); got != want {
			t.Errorf("onCalendar(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		tag, version string
		want         bool
	}{
		{"v0.2.0", "v0.1.0", true},
		{"v0.10.0", "v0.9.0", true},
		{"v1.0.0", "v0.99.99", true},
		{"v0.1.1", "v0.1.0", true},
		{"0.2.0", "v0.1.0", true},
		{"v0.2.0", "v0.2.0-rc1", true},
		{"v0.1.0", "v0.1.0", false},
		{"v0.1.0", "v0.2.0", false},
		{"v0.9.0", "v0.10.0", false},
		{"v0.2.0-rc2", "v0.2.0", false},
		{"v0.2.0+build5", "v0.2.0", false},
		{"v1.0.0", "dev", false},
		{"dev", "v0.1.0", false},
		{"", "v0.1.0", false},
		{"v1.0", "v0.1.0", false},
		{"v1.x.0", "v0.1.0", false},
		{"latest", "v0.1.0", false},
	} {
		if got := newer(c.tag, c.version); got != c.want {
			t.Errorf("newer(%q, %q) = %v", c.tag, c.version, got)
		}
	}
}

func TestChecksum(t *testing.T) {
	sums := "AAAA  compassvpn-agent-linux-amd64v3\nbbbb  compassvpn-agent-linux-amd64\ncccc *compassvpn-agent-linux-arm64\n\n"
	for name, want := range map[string]string{
		"compassvpn-agent-linux-amd64":   "bbbb",
		"compassvpn-agent-linux-amd64v3": "aaaa",
		"compassvpn-agent-linux-arm64":   "cccc",
		"compassvpn-agent-linux-riscv64": "",
		"compassvpn-agent-linux":         "",
	} {
		if got := checksum(sums, name); got != want {
			t.Errorf("checksum(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestWithIdentifier(t *testing.T) {
	if text, id := withIdentifier("DONOR=x\nIDENTIFIER=abc\n", env.Env{"IDENTIFIER": "old"}); id != "" || text != "DONOR=x\nIDENTIFIER=abc\n" {
		t.Errorf("own id: %q %q", text, id)
	}
	// An empty value counts as missing, and the agent's current id wins over a new one.
	text, id := withIdentifier("DONOR=x\nIDENTIFIER=\n", env.Env{"IDENTIFIER": "Kept123456"})
	if id != "Kept123456" || env.Parse(text)["IDENTIFIER"] != "Kept123456" || !strings.HasPrefix(text, "DONOR=x\nIDENTIFIER=\n") {
		t.Errorf("reuse: %q %q", text, id)
	}
	text, id = withIdentifier("DONOR=x", nil)
	if !regexp.MustCompile(`^[a-zA-Z0-9]{10}$`).MatchString(id) || text != "DONOR=x\nIDENTIFIER="+id+"\n" {
		t.Errorf("new: %q %q", text, id)
	}
	if _, id2 := withIdentifier("", nil); id2 == id {
		t.Error("two new identifiers are the same")
	}
}

// release serves a fake GitHub release: tag, this arch's binary and checksums.txt.
func release(t *testing.T, tag, binary, sum string) *httptest.Server {
	name := "compassvpn-agent-linux-" + runtime.GOARCH
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			json.NewEncoder(w).Encode(map[string]any{"tag_name": tag, "assets": []map[string]string{
				{"name": name, "browser_download_url": srv.URL + "/bin"},
				{"name": "checksums.txt", "browser_download_url": srv.URL + "/sums"},
			}})
		case "/bin":
			w.Write([]byte(binary))
		case "/sums":
			w.Write([]byte(sum + "  " + name + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestUpdate(t *testing.T) {
	good := sha256.Sum256([]byte("new binary"))
	bin := filepath.Join(t.TempDir(), "compassvpn-agent")
	for _, c := range []struct {
		name, version, sum, want string
		restarted, fails         bool
	}{
		{"older release", "v0.3.0", hex.EncodeToString(good[:]), "old binary", false, false},
		{"dev build", "dev", hex.EncodeToString(good[:]), "old binary", false, false},
		{"bad checksum", "v0.1.0", strings.Repeat("0", 64), "old binary", false, true},
		{"newer release", "v0.1.0", hex.EncodeToString(good[:]), "new binary", true, false},
	} {
		os.WriteFile(bin, []byte("old binary"), 0o755)
		srv := release(t, "v0.2.0", "new binary", c.sum)
		restarted := false
		err := update(srv.URL+"/latest", c.version, bin, func() error { restarted = true; return nil })
		if (err != nil) != c.fails || restarted != c.restarted {
			t.Errorf("%s: err=%v restarted=%v", c.name, err, restarted)
		}
		if b, _ := os.ReadFile(bin); string(b) != c.want {
			t.Errorf("%s: binary is %q", c.name, b)
		}
		if _, err := os.Stat(bin + ".new"); err == nil {
			t.Errorf("%s: left %s.new", c.name, bin)
		}
	}
	if err := update("http://127.0.0.1:1/latest", "v0.1.0", bin, nil); err == nil {
		t.Error("no error when the release URL is down")
	}
}

func TestListing(t *testing.T) {
	// The tester's order isn't sorted, and listing must keep it.
	metrics := `# HELP vpn_config vpn config up(working) or down(not working).
# TYPE vpn_config gauge
vpn_config{config_link="vless://id@b.example:443?security=reality#vless-tcp-reality-direct",config_name="vless-tcp-reality-direct",machine_id="m",ip="203.0.113.7",country="DE",config_protocol="vless",config_host="b.example",config_port="443",config_cipher="none",config_security="reality",config_type="tcp"} 87
vpn_config{config_link="vless://id@a.example:8080?path=%2Fx#vless-hu-cdn-1",config_name="vless-hu-cdn-1",machine_id="m",ip="203.0.113.7",country="DE",config_protocol="vless",config_host="a.example",config_port="8080",config_cipher="none",config_security="none",config_type="httpupgrade"} -1
vpn_config{config_link="vless://id@c.example:2053?q=\"x\"#vless-hu-tls-direct",config_name="vless-hu-tls-direct",machine_id="m",ip="203.0.113.7",country="DE",config_protocol="vless",config_host="c.example",config_port="2053",config_cipher="none",config_security="tls",config_type="httpupgrade"} 1234
`
	want := "\nvless-tcp-reality-direct (87 ms)\nvless://id@b.example:443?security=reality#vless-tcp-reality-direct\n\n" +
		"vless-hu-cdn-1 (-1)\nvless://id@a.example:8080?path=%2Fx#vless-hu-cdn-1\n\n" +
		"vless-hu-tls-direct (1234 ms)\nvless://id@c.example:2053?q=\"x\"#vless-hu-tls-direct\n\n"
	links := "vless://id@a.example:8080?path=%2Fx#vless-hu-cdn-1\nvless://id@d.example:80#name%20with%20space\n"
	if got := listing(metrics, links); got != want {
		t.Errorf("tested:\n%s\nwant:\n%s", got, want)
	}

	untested := "\nvless-hu-cdn-1 (not tested yet)\nvless://id@a.example:8080?path=%2Fx#vless-hu-cdn-1\n\n" +
		"name with space (not tested yet)\nvless://id@d.example:80#name%20with%20space\n\n"
	empty := "# HELP vpn_config vpn config up(working) or down(not working).\n# TYPE vpn_config gauge\n\n"
	for _, m := range []string{"", empty, "garbage {"} {
		if got := listing(m, links); got != untested {
			t.Errorf("metrics %q:\n%s", m, got)
		}
	}
	if got := listing("", ""); got != "No configs yet, the agent may still be starting\n" {
		t.Errorf("nothing: %q", got)
	}
}

func TestInstall(t *testing.T) {
	p := filepath.Join(t.TempDir(), "env")
	for _, text := range []string{"A=1\n", "A=2\n"} {
		if err := install(p, strings.NewReader(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(p); string(b) != text {
			t.Errorf("got %q, want %q", b, text)
		}
	}
	if _, err := os.Stat(p + ".new"); err == nil {
		t.Error("temp file left behind")
	}
}
