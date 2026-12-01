// Package service installs and manages the agent as systemd units and
// implements the start, stop, configs and logs commands.
package service

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/compassvpn/agent/env"
	"github.com/compassvpn/agent/logx"
	"github.com/compassvpn/agent/setup"
)

const unitDir = "/etc/systemd/system/"

// Every unit file Start may write. Stop removes them all.
var unitNames = []string{
	"compassvpn-agent.service",
	"compassvpn-agent-redeploy.service", "compassvpn-agent-redeploy.timer",
}

// Start installs this binary in env.Dir and links the compassvpn-agent command
// to it. A first install writes the example env file and stops, so it can be
// filled in. After that it writes the units and starts the agent.
func Start(version, example string) error {
	if os.Geteuid() != 0 {
		return errors.New("start needs root")
	}
	if err := setup.CheckOS(); err != nil {
		return err
	}
	if err := os.MkdirAll(env.Dir, 0o755); err != nil {
		return err
	}
	if err := installSelf(); err != nil {
		return err
	}
	b, err := os.ReadFile(env.File)
	if os.IsNotExist(err) {
		text, _ := withIdentifier(example)
		if err := install(env.File, strings.NewReader(text), 0o600); err != nil {
			return err
		}
		logx.Info("Wrote the env file, fill it in and run compassvpn-agent start", "path", env.File)
		return nil
	}
	if err != nil {
		return err
	}
	text, added := withIdentifier(string(b))
	e := env.Parse(text)
	var missing []string
	for _, k := range []string{"CF_API_TOKEN", "CF_ZONE_ID"} {
		if e[k] == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("fill in %s in %s, then run compassvpn-agent start", strings.Join(missing, " and "), env.File)
	}
	if added {
		if err := install(env.File, strings.NewReader(text), 0o600); err != nil {
			return err
		}
		logx.Info("Added an IDENTIFIER to the env file", "identifier", e["IDENTIFIER"])
	}

	want := units(e)
	enable := []string{"compassvpn-agent.service"}
	var gone []string
	for _, name := range unitNames {
		if u, ok := want[name]; ok {
			if err := install(unitDir+name, strings.NewReader(u), 0o644); err != nil {
				return err
			}
			if strings.HasSuffix(name, ".timer") {
				enable = append(enable, name)
			}
		} else if _, err := os.Stat(unitDir + name); err == nil {
			gone = append(gone, name)
		}
	}
	if err := stopUnits(gone); err != nil {
		return err
	}
	for _, name := range gone {
		os.Remove(unitDir + name)
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	// restart, not enable --now, so a running timer picks up a new OnCalendar.
	if err := systemctl(append([]string{"enable"}, enable...)...); err != nil {
		return err
	}
	if err := systemctl(append([]string{"restart"}, enable...)...); err != nil {
		return err
	}
	logx.Info("Agent started", "version", version, "links", "compassvpn-agent configs")
	return nil
}

// installSelf copies this binary to env.Bin, unless it runs from there, and
// points the compassvpn-agent command at it.
func installSelf() error {
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		return err
	}
	if self != env.Bin {
		f, err := os.Open(self)
		if err != nil {
			return err
		}
		err = install(env.Bin, f, 0o755)
		f.Close()
		if err != nil {
			return err
		}
		logx.Info("Installed the binary", "path", env.Bin)
	}
	if target, _ := os.Readlink(env.Link); target != env.Bin {
		os.Remove(env.Link)
		return os.Symlink(env.Bin, env.Link)
	}
	return nil
}

// Stop stops the agent and removes its units. env.Dir and the command stay, so
// start brings it back with the same settings, certificates and WARP accounts.
func Stop() error {
	if os.Geteuid() != 0 {
		return errors.New("stop needs root")
	}
	var names []string
	for _, name := range unitNames {
		if _, err := os.Stat(unitDir + name); err == nil {
			names = append(names, name)
		}
	}
	if err := stopUnits(names); err != nil {
		return err
	}
	for _, name := range names {
		os.Remove(unitDir + name)
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	logx.Info("Agent stopped", "kept", env.Dir+" and the host changes from setup")
	return nil
}

// Logs shows the agent's journal.
func Logs(args []string) error {
	cmd := exec.Command("journalctl", append([]string{"-u", "compassvpn-agent", "--no-pager", "-n", "100"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// stopUnits disables and stops the main service and the timers among names.
// The oneshot services only ever run from their timers.
func stopUnits(names []string) error {
	var stop []string
	for _, name := range names {
		if name == "compassvpn-agent.service" || strings.HasSuffix(name, ".timer") {
			stop = append(stop, name)
		}
	}
	if len(stop) == 0 {
		return nil
	}
	return systemctl(append([]string{"disable", "--now"}, stop...)...)
}

var emptyIdentifier = regexp.MustCompile(`(?m)^IDENTIFIER=[ \t]*\r?$`)

// withIdentifier returns the env text with an IDENTIFIER, since the keys, the
// UUID and the DNS names all derive from it. It fills in an empty one or adds
// one, and reports whether it did.
func withIdentifier(text string) (string, bool) {
	if env.Parse(text)["IDENTIFIER"] != "" {
		return text, false
	}
	line := "IDENTIFIER=" + newIdentifier()
	if emptyIdentifier.MatchString(text) {
		return emptyIdentifier.ReplaceAllLiteralString(text, line), true
	}
	return strings.TrimRight(text, "\n") + "\n" + line + "\n", true
}

// newIdentifier returns 10 random letters and digits.
func newIdentifier() string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, 10)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		b[i] = chars[n.Int64()]
	}
	return string(b)
}

// units returns the unit files for e by name: the agent, plus the redeploy
// timer when REDEPLOY_INTERVAL asks for one.
func units(e env.Env) map[string]string {
	u := map[string]string{"compassvpn-agent.service": mainUnit}
	if cal := onCalendar(e["REDEPLOY_INTERVAL"]); cal != "" {
		u["compassvpn-agent-redeploy.service"] = redeployService
		u["compassvpn-agent-redeploy.timer"] = fmt.Sprintf(redeployTimer, cal)
	}
	return u
}

var intervalRe = regexp.MustCompile(`^([0-9]+)([dm])$`)

// onCalendar maps REDEPLOY_INTERVAL to a timer's OnCalendar: Nd is every N
// days, Nm every N months, at 04:00. It returns "" for anything else, 0d and
// 0m included. systemd rejects a step past the end of the field, so 31d and up
// runs on day 1 and 12m and up in January.
func onCalendar(interval string) string {
	m := intervalRe.FindStringSubmatch(interval)
	if m == nil {
		return ""
	}
	n, err := strconv.Atoi(m[1])
	switch {
	case err != nil || n == 0:
		return ""
	case m[2] == "d" && n >= 31:
		return "*-*-1 04:00:00"
	case m[2] == "d":
		return fmt.Sprintf("*-*-1/%d 04:00:00", n)
	case n >= 12:
		return "*-1-1 04:00:00"
	}
	return fmt.Sprintf("*-1/%d-1 04:00:00", n)
}

// mainUnit runs the host steps as full root in ExecStartPre, then the agent
// sandboxed with two capabilities, writing only to its data, logs and run
// folders. setup creates those, and the "-" lets setup itself start without
// them. setup gets 15 minutes for apt and the geo downloads. Caddy warns about
// an empty $HOME unless all three XDG dirs are set.
var mainUnit = fmt.Sprintf(`[Unit]
Description=CompassVPN agent
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStartPre=+%[1]s setup
ExecStart=%[1]s run
Restart=always
RestartSec=5
TimeoutStartSec=15min
TimeoutStopSec=20
LimitNOFILE=1048576
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=-%[2]s -%[3]s -%[4]s
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
MemoryHigh=80%%
Environment=XDG_DATA_HOME=%[2]s XDG_CONFIG_HOME=%[2]s/config XDG_CACHE_HOME=%[2]s/cache XRAY_LOCATION_ASSET=%[5]s

[Install]
WantedBy=multi-user.target
`, env.Bin, env.DataDir, env.LogDir, env.RunDir, env.AssetDir)

const redeployService = `[Unit]
Description=CompassVPN agent redeploy

[Service]
Type=oneshot
ExecStart=systemctl restart compassvpn-agent.service
`

const redeployTimer = `[Unit]
Description=CompassVPN agent redeploy

[Timer]
OnCalendar=%s

[Install]
WantedBy=timers.target
`

// install writes r to path through a temp file and a rename, so a reader or a
// running binary never sees half a file.
func install(path string, r io.Reader, perm os.FileMode) error {
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, perm)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func systemctl(args ...string) error {
	if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
