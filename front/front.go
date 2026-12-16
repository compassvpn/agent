// Package front builds Caddy's JSON config: the TLS fronts on 2053 and 8443,
// the plain HTTP fronts on 8080 and 8880, the decoy site, the 2087 fallback
// and Let's Encrypt certificate automation over Cloudflare DNS.
package front

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"strings"

	"github.com/caddyserver/certmagic"

	"github.com/compassvpn/agent/config"
	"github.com/compassvpn/agent/env"
)

// FallbackSocket is the abstract socket where xray's 2087 inbound sends
// anything that isn't a client (PROXY protocol v1, xver 1).
const FallbackSocket = config.FallbackSocket

type Input struct {
	Routes  []config.Route
	Direct  string // direct subdomain, the certificate subject
	Fake    string // FAKE_WEBSITE, the decoy
	CFToken string
	Debug   bool // DEBUG: log everything
}

type (
	dict = map[string]any
	list = []any
)

// The public ports and their protocols. 2053 and 8443 are TLS.
var protocols = map[int]list{8080: {"h1", "h2c"}, 8880: {"h1", "h2c"}, 2053: {"h1", "h2"}, 8443: {"h1", "h2", "h3"}}

// forbidden answers 403 on the paths scanners try.
var forbidden = dict{
	"match": list{dict{"vars_regexp": dict{"{http.request.uri}": dict{
		"pattern": `(?i)/\.git/.*$|/\.env$|/\.config$|/\.htaccess$|/wp-admin/.*$|/admin/.*$|/administrator/.*$|/wp-login\.php$|/phpmyadmin/.*$|/mysql/.*$`,
	}}}},
	"handle":   list{dict{"handler": "static_response", "status_code": 403}},
	"terminal": true,
}

func Build(in Input) ([]byte, error) {
	if in.Direct == "" || in.Fake == "" {
		return nil, errors.New("Caddy needs the direct name and FAKE_WEBSITE")
	}
	servers := dict{}
	for port := range protocols {
		servers[fmt.Sprintf("s%d", port)] = server(in, port)
	}
	// xray hands the stream over decrypted, with a PROXY v1 header in front
	servers["fallback2087"] = dict{
		"listen":            list{"unix/@" + FallbackSocket},
		"listener_wrappers": list{dict{"wrapper": "proxy_protocol", "timeout": "5s"}, dict{"wrapper": "tls"}},
		"protocols":         list{"h1", "h2c"},
		"automatic_https":   dict{"disable": true},
		"logs":              dict{},
		"routes":            list{dict{"handle": top(nil)}, forbidden, decoy(in.Fake)},
	}
	issuer := dict{"module": "acme", "ca": certmagic.LetsEncryptProductionCA, "challenges": dict{"dns": dict{"provider": dict{"name": "cloudflare", "api_token": in.CFToken}}}}
	// A client that hangs up mid-stream is routine for xhttp, so the proxy
	// logs errors only, unless DEBUG is on. At WARN the access log gets only
	// 5xx replies. The admin API is off on purpose, so its logger, whose only
	// line says so, is muted. Caddy rolls its files at 100 MB and keeps 2.
	level, proxyLevel := "WARN", "ERROR"
	if in.Debug {
		level, proxyLevel = "DEBUG", "DEBUG"
	}
	file := func(name string) dict {
		return dict{"output": "file", "filename": name, "roll_size_mb": 100, "roll_keep": 2}
	}
	return json.MarshalIndent(dict{
		"admin": dict{"disabled": true, "config": dict{"persist": false}},
		"logging": dict{"logs": dict{
			"default": dict{"level": level, "writer": file(env.CaddyErrorLog), "exclude": list{"admin", "http.handlers.reverse_proxy", "http.log.access"}},
			"proxy":   dict{"level": proxyLevel, "writer": file(env.CaddyErrorLog), "include": list{"http.handlers.reverse_proxy"}},
			"access":  dict{"level": level, "writer": file(env.CaddyAccessLog), "include": list{"http.log.access"}},
		}},
		"apps": dict{
			"http": dict{"servers": servers},
			"tls": dict{
				"certificates": dict{"automate": list{in.Direct}},
				"automation":   dict{"policies": list{dict{"subjects": list{in.Direct}, "key_type": "p256", "issuers": list{issuer}}}},
			},
		},
	}, "", "  ")
}

// server is one public port: the hardening, the client IP, the xray routes
// and the decoy for everything else.
func server(in Input, port int) dict {
	var set dict
	if port == 8443 {
		set = dict{"Alt-Svc": list{`h3=":8443"; ma=86400`}, "Strict-Transport-Security": list{"max-age=31536000; includeSubDomains; preload"}}
	}
	routes := list{
		dict{"handle": top(set)},
		// Cloudflare sends the client's address in Cf-Connecting-Ip
		dict{"match": list{dict{"header": dict{"Cf-Connecting-Ip": list{"*"}}}}, "handle": list{dict{"handler": "vars", "client_ip": "{http.request.header.Cf-Connecting-Ip}"}}},
	}
	if port == 8443 {
		routes = append(routes, dict{"match": list{dict{"protocol": "http/3"}}, "handle": list{dict{"handler": "headers", "response": dict{"set": dict{"QUIC-Status": list{"h3"}}}}}})
	}
	routes = append(routes, forbidden)
	for _, r := range in.Routes {
		if r.Port == port {
			routes = append(routes, proxy(r)...)
		}
	}
	s := dict{
		"listen":          list{fmt.Sprintf(":%d", port)},
		"protocols":       protocols[port],
		"automatic_https": dict{"disable": true},
		"logs":            dict{},
		"routes":          append(routes, decoy(in.Fake)),
	}
	if port == 2053 || port == 8443 {
		s["listener_wrappers"] = list{dict{"wrapper": "http_redirect"}, dict{"wrapper": "tls"}}
		// Cloudflare dials the origin with SNI = the cdn name, so the direct
		// certificate answers every name.
		s["tls_connection_policies"] = list{dict{"protocol_min": "tls1.3", "default_sni": in.Direct, "fallback_sni": in.Direct}}
	}
	return s
}

// top is the first route of every server. It deletes Server, on Caddy's own
// replies too, and Via, which reverse_proxy adds, and takes the peer as the
// client IP. set adds response headers.
func top(set dict) list {
	resp := dict{"delete": list{"Server"}}
	if set != nil {
		resp["set"] = set
	}
	return list{
		dict{"handler": "headers", "response": resp},
		dict{"handler": "headers", "response": dict{"delete": list{"Via"}, "deferred": true}},
		dict{"handler": "vars", "client_ip": "{http.request.remote.host}"},
	}
}

// proxy sends one xray path to its socket. xray trusts X-Forwarded-For, so
// it's always set here: the client from Cloudflare on cdn paths, the peer on
// direct ones.
func proxy(r config.Route) list {
	xff := "{http.request.remote.host}"
	if strings.Contains(r.Path, "/cdn/") {
		xff = "{http.vars.client_ip}"
	}
	rp := dict{
		"handler":   "reverse_proxy",
		"upstreams": list{dict{"dial": "unix/@" + r.Socket}},
		"headers":   dict{"request": dict{"set": dict{"X-Forwarded-For": list{xff}}, "delete": list{"Via", "X-Forwarded-Proto", "X-Forwarded-Host"}}},
	}
	if r.Kind == "hu" {
		// exact path, and 404 unless it's a websocket upgrade
		return list{
			dict{"match": list{dict{"path": list{r.Path}, "header": dict{"Upgrade": list{"websocket"}}}}, "handle": list{rp}, "terminal": true},
			dict{"match": list{dict{"path": list{r.Path}}}, "handle": list{dict{"handler": "static_response", "status_code": 404}}, "terminal": true},
		}
	}
	rp["flush_interval"] = -1
	// xray's CORS headers, only its browser dialer needs them
	rp["headers"].(dict)["response"] = dict{"delete": list{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"}}
	rp["transport"] = dict{"protocol": "http", "versions": list{"1.1"}, "keep_alive": dict{"max_idle_conns_per_host": 128}}
	if r.Kind == "xhttp_grpc" {
		rp["transport"] = dict{"protocol": "http", "versions": list{"h2c"}}
	}
	return list{dict{"match": list{dict{"path": list{r.Path, r.Path + "/*"}}}, "handle": list{rp}, "terminal": true}}
}

// decoy shows the fake site as it is.
func decoy(fake string) dict {
	return dict{"handle": list{dict{
		"handler":   "reverse_proxy",
		"upstreams": list{dict{"dial": net.JoinHostPort(fake, "443")}},
		"transport": dict{"protocol": "http", "tls": dict{"server_name": fake}},
		"headers":   dict{"request": dict{"set": dict{"Host": list{fake}}, "delete": list{"Via"}}},
	}}, "terminal": true}
}

// CertFiles returns where Caddy stores the certificate and key for domain.
func CertFiles(storage, domain string) (crt, key string) {
	issuer := (&certmagic.ACMEIssuer{CA: certmagic.LetsEncryptProductionCA}).IssuerKey()
	return path.Join(storage, certmagic.StorageKeys.SiteCert(issuer, domain)),
		path.Join(storage, certmagic.StorageKeys.SitePrivateKey(issuer, domain))
}
