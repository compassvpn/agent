// Package service runs the agent as a systemd unit: start, stop, configs, logs.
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
	"strings"

	"github.com/compassvpn/agent/config"
	"github.com/compassvpn/agent/env"
	"github.com/compassvpn/agent/logx"
	"github.com/compassvpn/agent/setup"
)

const (
	unit     = "compassvpn-agent.service"
	unitFile = "/etc/systemd/system/" + unit
)

// Start installs the binary and starts the unit. A first install only writes
// the env file, to be filled in.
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

	u := mainUnit
	if config.Enabled(e, "vless-xicmp-direct") {
		u = strings.ReplaceAll(u, "CAP_NET_ADMIN", "CAP_NET_ADMIN CAP_NET_RAW") // raw ICMP sockets
	}
	if err := install(unitFile, strings.NewReader(u), 0o644); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	// restart, so a running agent picks up the new env and binary.
	if err := systemctl("enable", unit); err != nil {
		return err
	}
	if err := systemctl("restart", unit); err != nil {
		return err
	}
	logx.Info("Agent started", "version", version, "links", "compassvpn-agent configs")
	return nil
}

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

// Stop keeps env.Dir and the command, so start brings the node back as it was.
func Stop() error {
	if os.Geteuid() != 0 {
		return errors.New("stop needs root")
	}
	if _, err := os.Stat(unitFile); err == nil {
		if err := systemctl("disable", "--now", unit); err != nil {
			return err
		}
		os.Remove(unitFile)
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	setup.TorrentFilter(false)
	logx.Info("Agent stopped", "kept", env.Dir+" and the host changes from setup")
	return nil
}

func Logs(args []string) error {
	cmd := exec.Command("journalctl", append([]string{"-u", "compassvpn-agent", "--no-pager", "-n", "100"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

var emptyIdentifier = regexp.MustCompile(`(?m)^IDENTIFIER=[ \t]*\r?$`)

// withIdentifier fills in or adds an IDENTIFIER and reports whether it did.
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

func newIdentifier() string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, 10)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		b[i] = chars[n.Int64()]
	}
	return string(b)
}

// setup runs as full root, then the agent sandboxed. The "-" lets setup start
// before it creates the dirs, and it gets 15 minutes for the geo downloads.
// Caddy warns about $HOME without all three XDG dirs.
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
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths=-%[2]s -%[3]s -%[4]s
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
MemoryHigh=80%%
Environment=XDG_DATA_HOME=%[2]s XDG_CONFIG_HOME=%[2]s/config XDG_CACHE_HOME=%[2]s/cache XRAY_LOCATION_ASSET=%[5]s

[Install]
WantedBy=multi-user.target
`, env.Bin, env.DataDir, env.LogDir, env.RunDir, env.AssetDir)

// install renames a temp file into place, so nobody sees half a file.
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
