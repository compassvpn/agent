// Package config builds the xray config, the client links and Caddy's routes.
package config

import (
	"fmt"
	"strings"

	"github.com/compassvpn/agent/env"
)

// Where the 2087 inbound sends non-clients. Caddy serves the decoy there.
const FallbackSocket = "fallback-2087"

// Route is one inbound Caddy fronts: Port and Path to xray's @Socket.
type Route struct {
	Port   int    // 8080, 8880, 2053 or 8443
	Kind   string // "hu" (httpupgrade), "xhttp" (HTTP/1.1) or "xhttp_grpc" (h2c)
	Path   string // e.g. /abcdefghij/tls/cdn
	Socket string // the inbound tag
}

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
	// The direct name's cert in Caddy's storage. Missing or expired drops the
	// TLS inbounds.
	CertFile string
	KeyFile  string
	// Warps returns n WARP accounts. On an error the config falls back to the
	// direct outbound and run retries later.
	Warps func(n int) ([]Warp, error)
	// AnswerSize returns the size of the answer to FirstRequest(host) on addr,
	// or an error if it isn't always the same.
	AnswerSize func(addr, host string) (int, error)
	// vless-xdns-direct's tunnel name (none drops the inbound) and the
	// host's own IPv4, where UDP 53 binds.
	XDNSName string
	HostIP   string
	// Whether raw ICMP sockets open for IPv4 and IPv6. Without them
	// vless-xicmp-direct would stop xray, so it's left out.
	RawICMP bool
}

type Result struct {
	Xray            map[string]any // the whole xray config
	Links           []string       // client links
	Subdomain       string         // cdn name (proxied record)
	DirectSubdomain string         // direct name (plain record, certificate subject)
	Routes          []Route
}

func Names(e env.Env, serverIP, domain string) (sub, direct string) {
	name := strings.ToLower(e["IDENTIFIER"]) + "-" + strings.ReplaceAll(serverIP, ".", "")
	return name + "." + domain, name + "-direct." + domain
}

func Enabled(e env.Env, name string) bool {
	_, ok := inboundCounts(e)[name]
	return ok
}

func Build(in Input) (*Result, error) {
	return build(in, certUsable(in.CertFile, in.KeyFile))
}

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
		// IPv4 only: targetStrategy for sites, sockopt for the endpoint.
		"targetStrategy": "ForceIPv4",
		"streamSettings": dict{"sockopt": dict{"domainStrategy": "ForceIPv4"}},
	}
}
