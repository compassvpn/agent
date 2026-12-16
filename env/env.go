// Package env reads the settings and holds the shared paths and ports.
package env

import (
	"os"
	"strings"
)

// The unit lets the agent write only DataDir, LogDir and RunDir.
const (
	Dir       = "/root/compassvpn"
	Bin       = Dir + "/compassvpn-agent"
	File      = Dir + "/env"
	DataDir   = Dir + "/data"
	LogDir    = Dir + "/logs"
	RunDir    = Dir + "/run"        // the generated configs
	AssetDir  = DataDir + "/assets" // XRAY_LOCATION_ASSET
	GeoIPDir  = DataDir + "/geoip"  // xray-exporter's GeoLite2 files
	CaddyDir  = DataDir + "/caddy"  // Caddy's storage, since XDG_DATA_HOME=DataDir
	WarpFile  = DataDir + "/warp.json"
	LinksFile = DataDir + "/config-links.txt"
	Trackers  = AssetDir + "/trackers.txt"
	Link      = "/usr/local/bin/compassvpn-agent" // symlink to Bin

	XrayAccessLog  = LogDir + "/xray_access.log"
	XrayErrorLog   = LogDir + "/xray_error.log"
	CaddyAccessLog = LogDir + "/caddy_access.log"
	CaddyErrorLog  = LogDir + "/caddy_error.log"
)

// Loopback ports. setup reserves them so outgoing connections can't take them.
const (
	XrayAPIPort      = 54321
	XrayExporterPort = 29550
	NodeExporterPort = 29100
	MetricsPort      = 25000 // the agent's own vpn_config metrics
)

type Env map[string]string

func Load(path string) (Env, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(string(b)), nil
}

// Parse reads KEY=VALUE lines and strips one pair of quotes around a value.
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

func (e Env) Get(key, def string) string {
	if v := e[key]; v != "" {
		return v
	}
	return def
}

// On: true, on, yes or 1, in any case.
func (e Env) On(key string) bool {
	switch strings.ToLower(e[key]) {
	case "true", "on", "yes", "1":
		return true
	}
	return false
}
