// Package front builds Caddy's config: the fronts, the decoy, the 2087
// fallback and the cert over Cloudflare DNS.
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

const FallbackSocket = config.FallbackSocket

type Input struct {
	Routes  []config.Route
	Direct  string // the cert subject
	Fake    string // FAKE_WEBSITE
	CFToken string
	Debug   bool
}

type (
	dict = map[string]any
	list = []any
)

// 2053 and 8443 are TLS.
var protocols = map[int]list{8080: {"h1", "h2c"}, 8880: {"h1", "h2c"}, 2053: {"h1", "h2"}, 8443: {"h1", "h2", "h3"}}

// 403 for the paths scanners try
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
	// decrypted, with a PROXY v1 header in front
	servers["fallback2087"] = dict{
		"listen":            list{"unix/@" + FallbackSocket},
		"listener_wrappers": list{dict{"wrapper": "proxy_protocol", "timeout": "5s"}, dict{"wrapper": "tls"}},
		"protocols":         list{"h1", "h2c"},
		"automatic_https":   dict{"disable": true},
		"logs":              dict{},
		"routes":            list{dict{"handle": top(nil)}, forbidden, decoy(in.Fake)},
	}
	issuer := dict{"module": "acme", "ca": certmagic.LetsEncryptProductionCA, "challenges": dict{"dns": dict{"provider": dict{"name": "cloudflare", "api_token": in.CFToken}}}}
	// xhttp clients hang up mid-stream all the time, so the proxy logs errors
	// only. The admin logger only says the API is off, so it's muted.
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

func server(in Input, port int) dict {
	var set dict
	if port == 8443 {
		set = dict{"Alt-Svc": list{`h3=":8443"; ma=86400`}, "Strict-Transport-Security": list{"max-age=31536000; includeSubDomains; preload"}}
	}
	routes := list{
		dict{"handle": top(set)},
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
		// Cloudflare sends the cdn name as SNI, so the direct cert answers all.
		s["tls_connection_policies"] = list{dict{"protocol_min": "tls1.3", "default_sni": in.Direct, "fallback_sni": in.Direct}}
	}
	return s
}

// top is every server's first route. set adds response headers.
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

// xray trusts X-Forwarded-For, so it's always set: Cloudflare's client on cdn
// paths, the peer on direct ones.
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
		// exact path, 404 unless it's a websocket upgrade
		return list{
			dict{"match": list{dict{"path": list{r.Path}, "header": dict{"Upgrade": list{"websocket"}}}}, "handle": list{rp}, "terminal": true},
			dict{"match": list{dict{"path": list{r.Path}}}, "handle": list{dict{"handler": "static_response", "status_code": 404}}, "terminal": true},
		}
	}
	rp["flush_interval"] = -1
	// CORS headers, only xray's browser dialer needs them
	rp["headers"].(dict)["response"] = dict{"delete": list{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"}}
	rp["transport"] = dict{"protocol": "http", "versions": list{"1.1"}, "keep_alive": dict{"max_idle_conns_per_host": 128}}
	if r.Kind == "xhttp_grpc" {
		rp["transport"] = dict{"protocol": "http", "versions": list{"h2c"}}
	}
	return list{dict{"match": list{dict{"path": list{r.Path, r.Path + "/*"}}}, "handle": list{rp}, "terminal": true}}
}

func decoy(fake string) dict {
	return dict{"handle": list{dict{
		"handler":   "reverse_proxy",
		"upstreams": list{dict{"dial": net.JoinHostPort(fake, "443")}},
		"transport": dict{"protocol": "http", "tls": dict{"server_name": fake}},
		"headers":   dict{"request": dict{"set": dict{"Host": list{fake}}, "delete": list{"Via"}}},
	}}, "terminal": true}
}

func CertFiles(storage, domain string) (crt, key string) {
	issuer := (&certmagic.ACMEIssuer{CA: certmagic.LetsEncryptProductionCA}).IssuerKey()
	return path.Join(storage, certmagic.StorageKeys.SiteCert(issuer, domain)),
		path.Join(storage, certmagic.StorageKeys.SitePrivateKey(issuer, domain))
}
