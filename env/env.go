// Package env reads the agent's settings and holds the paths and ports that
// every part of the agent shares.
package env

import (
	"os"
	"strings"
)

// Everything the agent keeps lives in Dir. The unit lets the agent write only
// DataDir, LogDir and RunDir.
const (
	Dir       = "/root/compassvpn"
	Bin       = Dir + "/compassvpn-agent"
	File      = Dir + "/env"
	DataDir   = Dir + "/data" // certificates, WARP accounts, geo files, config-links.txt
	LogDir    = Dir + "/logs"
	RunDir    = Dir + "/run"        // the generated configs
	AssetDir  = DataDir + "/assets" // xray's geo files and the tracker list, XRAY_LOCATION_ASSET
	GeoIPDir  = DataDir + "/geoip"  // xray-exporter's GeoLite2 files
	CaddyDir  = DataDir + "/caddy"  // Caddy's storage, since XDG_DATA_HOME=DataDir
	WarpFile  = DataDir + "/warp.json"
	LinksFile = DataDir + "/config-links.txt" // the client links, for `compassvpn-agent configs`
	Trackers  = AssetDir + "/trackers.txt"
	Link      = "/usr/local/bin/compassvpn-agent" // the command, a symlink to Bin

	XrayAccessLog  = LogDir + "/xray_access.log"
	XrayErrorLog   = LogDir + "/xray_error.log"
	CaddyAccessLog = LogDir + "/caddy_access.log"
	CaddyErrorLog  = LogDir + "/caddy_error.log"
)

// Loopback ports. setup reserves them, so an outgoing connection never takes
// one before the tool that listens on it starts.
const (
	XrayAPIPort      = 54321
	XrayExporterPort = 29550
	NodeExporterPort = 29100
	MetricsPort      = 25000 // the agent's own vpn_config metrics
)

// Env holds the KEY=VALUE settings from the env file.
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
