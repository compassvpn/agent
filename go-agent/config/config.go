// Package config builds the xray config and the client links. It's a port of
// xray-config/config.py, adapted to one host: Caddy fronts the HTTP inbounds
// over abstract unix sockets, the certificate comes from Caddy's storage, and
// WARP runs inside xray.
package config

import (
	"fmt"
	"strings"

	"github.com/compassvpn/agent/env"
)

// FallbackSocket is the abstract socket where the 2087 inbound sends anything
// that isn't a client. Caddy serves the decoy site there.
const FallbackSocket = "fallback-2087"

// Route is one inbound that Caddy fronts. Caddy listens on Port and proxies
// Path to xray's abstract unix socket @Socket.
type Route struct {
	Port   int    // 8080, 8880, 2053 or 8443
	Kind   string // "hu" (httpupgrade), "xhttp" (HTTP/1.1) or "xhttp_grpc" (h2c, like nginx's grpc_pass)
	Path   string // for example /abcdefghij/tls/cdn
	Socket string // the inbound tag, xray listens on @Socket
}

// Warp is one WARP account.
type Warp struct {
	Addresses  []string `json:"addresses"`
	PrivateKey string   `json:"private_key"`
	PeerKey    string   `json:"peer_public_key"`
	Reserved   []int    `json:"reserved,omitempty"`
}

type Input struct {
	Env      env.Env
	ServerIP string
	Domain   string // the Cloudflare zone name, "" without Cloudflare
	// The direct name's certificate and key in Caddy's storage. The TLS
	// inbound is left out when they're missing or expired.
	CertFile string
	KeyFile  string
	// Warps returns n WARP accounts. It's called only in warp and
	// warp-selective modes. On an error the config falls back to the direct
	// outbound, as config.py does, and run retries the accounts later.
	Warps func(n int) ([]Warp, error)
	// The vless-xdns-direct tunnel name once its NS record is in place, and
	// the host's own IPv4, where UDP 53 binds. With no name the inbound is
	// left out.
	XDNSName string
	HostIP   string
}

type Result struct {
	Xray            map[string]any // the whole xray config
	Links           []string       // client links, in config.py's order and format
	Subdomain       string         // cdn name (proxied record)
	DirectSubdomain string         // direct name (plain record, certificate subject)
	Routes          []Route
}

// Names returns this node's cdn and direct subdomains, as config.py builds them.
func Names(e env.Env, serverIP, domain string) (sub, direct string) {
	name := strings.ToLower(e["IDENTIFIER"]) + "-" + strings.ReplaceAll(serverIP, ".", "")
	return name + "." + domain, name + "-direct." + domain
}

// Enabled reports whether XRAY_INBOUNDS turns on the inbound name.
func Enabled(e env.Env, name string) bool {
	_, ok := inboundCounts(e)[name]
	return ok
}

// Build is config.py's build with the one-host changes on top.
func Build(in Input) (*Result, error) {
	r, warps, err := build(in, certUsable(in.CertFile, in.KeyFile))
	if err != nil {
		return nil, err
	}
	adapt(r, in, warps)
	return r, nil
}

// adapt makes config.py's config fit one host: Caddy in front over abstract
// sockets, the certificate from Caddy's storage, errors on stdout, the API
// on loopback and WARP inside xray.
func adapt(r *Result, in Input, warps []Warp) {
	x := r.Xray
	delete(x, "_cert_serial") // nginx's reload trigger
	log := x["log"].(dict)
	log["access"], log["error"] = env.AccessLog, "" // "" is stdout
	for _, v := range x["inbounds"].(list) {
		ib := v.(dict)
		tag := ib["tag"].(string)
		ss, _ := ib["streamSettings"].(dict)
		for _, c := range asList(asDict(ss["tlsSettings"])["certificates"]) {
			c.(dict)["certificateFile"], c.(dict)["keyFile"] = in.CertFile, in.KeyFile
		}
		name := strings.TrimSuffix(strings.TrimRight(tag, "0123456789"), "-")
		if f, ok := fronted[name]; ok {
			ib["listen"] = "@" + tag
			delete(ib, "port")
			path := asDict(ss[pathKey[str(ss["network"])]])["path"]
			r.Routes = append(r.Routes, Route{f.port, f.kind, str(path), tag})
		}
		switch name {
		case "doko":
			ib["listen"] = "127.0.0.1"
		case "vless-tcp-tls-direct":
			ib["settings"].(dict)["fallbacks"] = list{dict{"dest": "@" + FallbackSocket, "xver": 1}}
		case "vless-xdns-direct":
			// Not 0.0.0.0, which clashes with a resolver stub on 127.0.0.53:53.
			ib["listen"] = in.HostIP
		}
	}
	obs := x["outbounds"].(list)
	for i, o := range obs {
		var n int
		if _, err := fmt.Sscanf(o.(dict)["tag"].(string), "warp%d", &n); err == nil {
			obs[i] = warpOutbound(n, warps[n])
		}
	}
}

// warpOutbound is one WARP account as xray's own WireGuard outbound, in
// place of config.py's wg-quick interface.
func warpOutbound(n int, w Warp) dict {
	s := dict{
		"secretKey": w.PrivateKey,
		"address":   w.Addresses,
		"peers": list{dict{
			"publicKey":  w.PeerKey,
			"endpoint":   "engage.cloudflareclient.com:2408",
			"allowedIPs": list{"0.0.0.0/0", "::/0"},
		}},
		"mtu": 1280,
		// Otherwise xray makes a kernel TUN and changes the host's routing.
		"noKernelTun": true,
	}
	if len(w.Reserved) > 0 {
		s["reserved"] = w.Reserved
	}
	return dict{
		"tag":      fmt.Sprintf("warp%d", n),
		"protocol": "wireguard",
		"settings": s,
		// IPv4 like the old warp outbounds: targetStrategy for the sites,
		// sockopt for the WARP endpoint. xray's WireGuard settings have no
		// domainStrategy anymore.
		"targetStrategy": "ForceIPv4",
		"streamSettings": dict{"sockopt": dict{"domainStrategy": "ForceIPv4"}},
	}
}
