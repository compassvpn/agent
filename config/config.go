// Package config builds the xray config and the client links for one host:
// Caddy fronts the HTTP inbounds over abstract unix sockets, the certificate
// comes from Caddy's storage, and WARP runs inside xray.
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
	Kind   string // "hu" (httpupgrade), "xhttp" (HTTP/1.1) or "xhttp_grpc" (h2c)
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
	// outbound, and run retries the accounts later.
	Warps func(n int) ([]Warp, error)
	// The vless-xdns-direct tunnel name once its NS record is in place, and
	// the host's own IPv4, where UDP 53 binds. With no name the inbound is
	// left out.
	XDNSName string
	HostIP   string
	// Whether xray can open raw ICMP sockets for both IPv4 and IPv6.
	// vless-xicmp-direct needs them, and without them xray won't start, so
	// the inbound is left out.
	RawICMP bool
}

type Result struct {
	Xray            map[string]any // the whole xray config
	Links           []string       // client links
	Subdomain       string         // cdn name (proxied record)
	DirectSubdomain string         // direct name (plain record, certificate subject)
	Routes          []Route
}

// Names returns this node's cdn and direct subdomains.
func Names(e env.Env, serverIP, domain string) (sub, direct string) {
	name := strings.ToLower(e["IDENTIFIER"]) + "-" + strings.ReplaceAll(serverIP, ".", "")
	return name + "." + domain, name + "-direct." + domain
}

// Enabled reports whether XRAY_INBOUNDS turns on the inbound name.
func Enabled(e env.Env, name string) bool {
	_, ok := inboundCounts(e)[name]
	return ok
}

// Build makes the xray config, the client links and Caddy's routes for this host.
func Build(in Input) (*Result, error) {
	return build(in, certUsable(in.CertFile, in.KeyFile))
}

// warpOutbound is one WARP account as xray's own WireGuard outbound.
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
		// IPv4 only: targetStrategy for the sites,
		// sockopt for the WARP endpoint. xray's WireGuard settings have no
		// domainStrategy anymore.
		"targetStrategy": "ForceIPv4",
		"streamSettings": dict{"sockopt": dict{"domainStrategy": "ForceIPv4"}},
	}
}
