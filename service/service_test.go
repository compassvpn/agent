package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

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

// release serves a fake GitHub release: tag, this arch's binary and SHA256SUMS.
func release(t *testing.T, tag, binary, sum string) *httptest.Server {
	name := "compassvpn-agent-linux-" + runtime.GOARCH
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			json.NewEncoder(w).Encode(map[string]any{"tag_name": tag, "assets": []map[string]string{
				{"name": name, "browser_download_url": srv.URL + "/bin"},
				{"name": "SHA256SUMS", "browser_download_url": srv.URL + "/sums"},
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
