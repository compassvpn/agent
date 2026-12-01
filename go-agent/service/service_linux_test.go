package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compassvpn/agent/env"
)

func TestInstallMode(t *testing.T) {
	// Round 1 left /etc/compassvpn/env at 0644, plus maybe a stale temp file.
	p := filepath.Join(t.TempDir(), "env")
	os.WriteFile(p, []byte("old"), 0o644)
	os.WriteFile(p+".new", []byte("stale"), 0o644)
	if err := install(p, strings.NewReader("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
}

// TestUnitsVerify has systemd check every unit file and OnCalendar value.
func TestUnitsVerify(t *testing.T) {
	analyze, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("no systemd-analyze")
	}
	for _, in := range []string{"1d", "10d", "30d", "31d", "45d", "1m", "11m", "12m", "24m"} {
		if out, err := exec.Command(analyze, "calendar", onCalendar(in)).CombinedOutput(); err != nil {
			t.Errorf("%s: systemd rejects %q: %s", in, onCalendar(in), out)
		}
	}
	dir := t.TempDir()
	var paths []string
	for name, text := range units(env.Env{"AUTO_UPDATE": "on", "REDEPLOY_INTERVAL": "10d"}) {
		paths = append(paths, filepath.Join(dir, name))
		os.WriteFile(paths[len(paths)-1], []byte(text), 0o644)
	}
	out, _ := exec.Command(analyze, append([]string{"verify", "--man=no"}, paths...)...).CombinedOutput()
	t.Logf("systemd-analyze verify:\n%s", out)
	// The binary isn't installed here; anything else is a real complaint.
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" && !strings.Contains(line, env.Bin) {
			t.Errorf("systemd-analyze: %s", line)
		}
	}
}
