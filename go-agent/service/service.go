// Package service installs and manages the agent as systemd units and
// implements the start, stop, update, configs and logs commands.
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
)

const unitDir = "/etc/systemd/system/"

// Every unit file Start may write. Stop removes them all.
var unitNames = []string{
	"compassvpn-agent.service",
	"compassvpn-agent-update.service", "compassvpn-agent-update.timer",
	"compassvpn-agent-redeploy.service", "compassvpn-agent-redeploy.timer",
}

// Start installs this binary and the env file, writes the units and starts them.
func Start(envFile, version string) error {
	if os.Geteuid() != 0 {
		return errors.New("start needs root")
	}
	b, err := os.ReadFile(envFile)
	if err != nil {
		return err
	}
	old, _ := env.Load(env.File)
	text, id := withIdentifier(string(b), old)
	if id != "" {
		logx.Warn("No IDENTIFIER in the env file, add this one to keep the same links", "identifier", id)
	}
	dir := filepath.Dir(env.File)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if err := install(env.File, strings.NewReader(text), 0o600); err != nil {
		return err
	}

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

	want := units(env.Parse(text))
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

// Stop stops the agent and removes what Start installed.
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
	old, _ := env.Load(env.File)
	if err := os.RemoveAll(filepath.Dir(env.File)); err != nil {
		return err
	}
	if err := os.Remove(env.Bin); err != nil && !os.IsNotExist(err) {
		return err
	}
	kv := []any{"kept", env.StateDir + " (certificates, WARP accounts), " + env.LogDir + " and the host tuning (sysctls, swap, UFW rules, journal cap)"}
	if id := old["IDENTIFIER"]; id != "" {
		kv = append(kv, "identifier", id)
	}
	logx.Info("Agent removed", kv...)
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

// withIdentifier returns the env text with an IDENTIFIER, since the keys, the
// UUID and the DNS names all derive from it. It takes the text's own, else
// the one the agent runs with now, else a new one like agent.yml's. It also
// returns the id when the text lacked one.
func withIdentifier(text string, old env.Env) (string, string) {
	if env.Parse(text)["IDENTIFIER"] != "" {
		return text, ""
	}
	id := old["IDENTIFIER"]
	if id == "" {
		id = newIdentifier()
	}
	return text + "\nIDENTIFIER=" + id + "\n", id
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

// units returns the unit files for e by name: the agent, plus the update and
// redeploy timers when AUTO_UPDATE and REDEPLOY_INTERVAL ask for them.
func units(e env.Env) map[string]string {
	u := map[string]string{"compassvpn-agent.service": mainUnit}
	if e.On("AUTO_UPDATE") {
		u["compassvpn-agent-update.service"] = updateService
		u["compassvpn-agent-update.timer"] = updateTimer
	}
	if cal := onCalendar(e["REDEPLOY_INTERVAL"]); cal != "" {
		u["compassvpn-agent-redeploy.service"] = redeployService
		u["compassvpn-agent-redeploy.timer"] = fmt.Sprintf(redeployTimer, cal)
	}
	return u
}

var intervalRe = regexp.MustCompile(`^([0-9]+)([dm])$`)

// onCalendar maps REDEPLOY_INTERVAL to a timer's OnCalendar, like agent.yml's
// cron: Nd is every N days, Nm every N months. It returns "" for anything
// else, 0d and 0m included. systemd rejects a step past the end of the field,
// so 31d and up runs on day 1 and 12m and up in January, as cron did.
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

// The host steps run as full root in ExecStartPre; the agent itself runs
// sandboxed with two capabilities. Caddy warns about an empty $HOME unless
// all three XDG dirs are set.
const mainUnit = `[Unit]
Description=CompassVPN agent
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStartPre=+/usr/local/bin/compassvpn-agent setup
ExecStart=/usr/local/bin/compassvpn-agent run
Restart=always
RestartSec=5
TimeoutStopSec=20
LimitNOFILE=1048576
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
StateDirectory=compassvpn
RuntimeDirectory=compassvpn
LogsDirectory=compassvpn
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
MemoryHigh=80%
Environment=XDG_DATA_HOME=/var/lib/compassvpn XDG_CONFIG_HOME=/var/lib/compassvpn/config XDG_CACHE_HOME=/var/lib/compassvpn/cache XRAY_LOCATION_ASSET=/var/lib/compassvpn/assets

[Install]
WantedBy=multi-user.target
`

const updateService = `[Unit]
Description=CompassVPN agent update

[Service]
Type=oneshot
ExecStart=/usr/local/bin/compassvpn-agent update
`

const updateTimer = `[Unit]
Description=Hourly CompassVPN agent update check

[Timer]
OnCalendar=hourly
RandomizedDelaySec=10m
Persistent=true

[Install]
WantedBy=timers.target
`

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
