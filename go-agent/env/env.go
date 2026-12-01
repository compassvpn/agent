// Package env reads the agent's settings and holds the paths and ports that
// every part of the agent shares.
package env

import (
	"os"
	"strings"
)

const (
	File      = "/etc/compassvpn/env" // the agent's copy of env_file
	Bin       = "/usr/local/bin/compassvpn-agent"
	StateDir  = "/var/lib/compassvpn" // systemd StateDirectory
	RunDir    = "/run/compassvpn"     // systemd RuntimeDirectory
	LogDir    = "/var/log/compassvpn" // systemd LogsDirectory
	AssetDir  = StateDir + "/assets"  // xray's geo files, XRAY_LOCATION_ASSET
	GeoIPDir  = StateDir + "/geoip"   // xray-exporter's GeoLite2 files
	CaddyDir  = StateDir + "/caddy"   // Caddy's storage, since XDG_DATA_HOME=StateDir
	WarpFile  = StateDir + "/warp.json"
	AccessLog = LogDir + "/xray_access.log"
)

// Loopback ports. setup reserves them, so an outgoing connection never takes
// one before the tool that listens on it starts.
const (
	XrayAPIPort      = 54321
	XrayExporterPort = 29550
	NodeExporterPort = 29100
	MetricsPort      = 25000 // the agent's own vpn_config metrics
)

// Env holds the KEY=VALUE settings from env_file.
type Env map[string]string

func Load(path string) (Env, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(string(b)), nil
}

// Parse reads KEY=VALUE lines. It skips blanks and comments and strips one
// pair of matching quotes around a value.
func Parse(s string) Env {
	e := Env{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		e[strings.TrimSpace(k)] = v
	}
	return e
}

// Get returns the value of key, or def when it's unset or empty.
func (e Env) Get(key, def string) string {
	if v := e[key]; v != "" {
		return v
	}
	return def
}

// On reports whether key is true, on, yes or 1, in any case.
func (e Env) On(key string) bool {
	switch strings.ToLower(e[key]) {
	case "true", "on", "yes", "1":
		return true
	}
	return false
}
