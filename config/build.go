package config

import (
	"cmp"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/uuid"

	"github.com/compassvpn/agent/env"
	"github.com/compassvpn/agent/logx"
)

//go:embed inbounds.json
var inboundsJSON []byte

// The xray config as JSON values.
type (
	dict = map[string]any
	list = []any
)

// defaultInbounds is XRAY_INBOUNDS when it's unset. vless-raw-http-direct,
// vless-xdns-direct and vless-xicmp-direct are opt-in.
const defaultInbounds = "vless-hu-direct,vless-hu-cdn,vless-tcp-tls-direct,vless-tcp-reality-direct,vless-xhttp-reality-direct,vless-hu-tls-direct,vless-hu-tls-cdn,vless-xhttp-quic-direct,vless-xhttp-quic-cdn,vless-xhttp-tls-direct,vless-xhttp-tls-cdn,vless-xhttp-direct,vless-xhttp-cdn"

// Tor's default exit policy (spam, usenet, SMB, old P2P) plus telnet, adb,
// memcached and 2525. 465 and 587 stay open so mail clients still work.
const abusePorts = "23,25,119,135-139,445,563,1214,2525,4661-4666,5555,6346-6429,6699,6881-6999,11211"

// trackerSites are the public BitTorrent tracker domains in geosite.dat.
const trackerSites = "geosite:category-public-tracker"

// GeoFiles are xray's geo files and where they come from. setup fetches any
// that are missing or a week old before xray starts, and xray refreshes them
// daily.
var GeoFiles = [][2]string{
	{"geoip.dat", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"},
	{"geosite.dat", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"},
	{"geoip_IR.dat", "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat"},
	{"geosite_IR.dat", "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat"},
}

const (
	cfDNS       = "https+local://security.cloudflare-dns.com/dns-query"
	controldDNS = "https+local://freedns.controld.com/no-ads-dating-drugs-gambling-malware-typo"
)

// xdnsResolvers is XDNS_RESOLVERS when it's unset: the resolvers that carry
// vless-xdns-direct's queries, which go in its link. Only udp:// works there:
// https:// also needs a tlsConfig, tcp:// is broken in xray 26.11.9, and one
// bad entry stops the whole client.
const xdnsResolvers = "udp://8.8.8.8:53,udp://1.1.1.1:53"

// fronted maps each inbound Caddy fronts to its port and route kind.
var fronted = map[string]struct {
	port int
	kind string
}{
	"vless-hu-direct":         {8080, "hu"},
	"vless-hu-cdn":            {8080, "hu"},
	"vless-hu-tls-direct":     {2053, "hu"},
	"vless-hu-tls-cdn":        {2053, "hu"},
	"vless-xhttp-direct":      {8880, "xhttp"},
	"vless-xhttp-cdn":         {8880, "xhttp"},
	"vless-xhttp-quic-direct": {8443, "xhttp_grpc"},
	"vless-xhttp-quic-cdn":    {8443, "xhttp_grpc"},
	"vless-xhttp-tls-direct":  {8443, "xhttp_grpc"},
	"vless-xhttp-tls-cdn":     {8443, "xhttp_grpc"},
}

// The inbounds that bind a port of their own, so they can't have replicas.
var noReplicas = map[string]bool{
	"vless-tcp-tls-direct":       true,
	"vless-tcp-reality-direct":   true,
	"vless-xhttp-reality-direct": true,
	"vless-raw-http-direct":      true,
	"vless-xdns-direct":          true,
	"vless-xicmp-direct":         true, // it takes every echo request
}

// pathKey is where each network keeps its path.
var pathKey = map[string]string{"ws": "wsSettings", "httpupgrade": "httpupgradeSettings", "xhttp": "xhttpSettings"}

// inbound is one configured inbound: an inbounds.json entry, or a replica of one.
type inbound struct {
	link string
	cdn  bool // "cloudflare" in inbounds.json
	x    dict // the xray inbound
}

// build makes the xray config and the client links.
// haveCert says whether the direct name's certificate is usable.
func build(in Input, haveCert bool) (*Result, error) {
	e := in.Env
	id := strings.ToLower(e["IDENTIFIER"])
	if id == "" {
		return nil, errors.New("IDENTIFIER is missing")
	}
	r := &Result{}
	if in.Domain != "" {
		r.Subdomain, r.DirectSubdomain = Names(e, in.ServerIP, in.Domain)
	}
	ibs, err := inbounds(in, id, r.Subdomain, r.DirectSubdomain)
	if err != nil {
		return nil, err
	}
	// A TLS inbound without its certificate would fail `xray -test`.
	if !haveCert {
		n := len(ibs)
		ibs = slices.DeleteFunc(ibs, func(ib inbound) bool { return asDict(ib.x["streamSettings"])["security"] == "tls" })
		if n > len(ibs) {
			logx.Warn("Skipped TLS inbounds with no cert", "count", n-len(ibs))
		}
	}

	// cdn inbounds only with Cloudflare set up, and first
	cf := e["CF_API_TOKEN"] != "" && e["CF_ZONE_ID"] != ""
	inbounds := list{dict{"listen": "127.0.0.1", "port": env.XrayAPIPort, "protocol": "tunnel", "settings": dict{"rewriteAddress": "127.0.0.1"}, "tag": "doko"}}
	for _, ib := range ibs {
		if ib.cdn && cf {
			inbounds = append(inbounds, ib.x)
		}
	}
	for _, ib := range ibs {
		if !ib.cdn {
			inbounds = append(inbounds, ib.x)
		}
	}
	for _, v := range inbounds[1:] {
		x := v.(dict)
		tag := x["tag"].(string)
		if f, ok := fronted[strings.TrimSuffix(strings.TrimRight(tag, "0123456789"), "-")]; ok {
			ss := x["streamSettings"].(dict)
			r.Routes = append(r.Routes, Route{f.port, f.kind, str(asDict(ss[pathKey[str(ss["network"])]])["path"]), tag})
		}
	}

	// One tag per category so the stats say what got dropped. Domain and port
	// rules go before the ip ones: first match wins, so they skip the DNS
	// lookup IPOnDemand needs.
	rules := list{
		dict{"inboundTag": list{"doko"}, "outboundTag": "api"},
		dict{"outboundTag": "block-private", "domain": list{"geosite:private"}},
		dict{"outboundTag": "block-iran", "domain": list{`regexp:.*\.ir$`, `regexp:.*\.xn--mgba3a4f16a$`, "ext:geosite_IR.dat:ir"}},
		dict{"outboundTag": "block-torrent", "protocol": list{"bittorrent"}},
		dict{"outboundTag": "block-ads", "domain": list{"ext:geosite_IR.dat:category-ads-all"}},
		dict{"outboundTag": "block-malware", "domain": list{"ext:geosite_IR.dat:malware", "ext:geosite_IR.dat:phishing", "ext:geosite_IR.dat:cryptominers"}},
	}
	if e.On("ANTI_ABUSE") {
		// xray's HTTP sniffer puts the request path in the :path attribute,
		// which catches HTTP tracker announces and scrapes.
		rules = append(rules, dict{"outboundTag": "block-torrent", "attrs": dict{":path": "info_hash="}})
		// TLS hides that path, so HTTPS trackers go by name. xray won't start
		// with a geosite code its file lacks.
		var sites []string
		if _, err := geodata.ParseDomainRules([]string{trackerSites}, geodata.Domain_Substr); err != nil {
			logx.Warn("Skipped the geosite tracker domains, geosite.dat doesn't have them", "error", err)
		} else {
			sites = append(sites, trackerSites)
		}
		b, _ := os.ReadFile(env.Trackers)
		listed := trackerHosts(string(b))
		if sites = append(sites, listed...); len(sites) > 0 {
			rules = append(rules, dict{"outboundTag": "block-torrent", "domain": sites})
		}
		rules = append(rules, dict{"outboundTag": "block-ports", "network": "tcp", "port": abusePorts})
		logx.Info("Anti-abuse on, blocking torrent trackers and outbound TCP ports", "listed_trackers", len(listed), "ports", abusePorts)
	}
	rules = append(rules,
		// Filtering resolvers (ControlD) answer 0.0.0.0 for blocked domains.
		// Catch that before geoip:private so it doesn't log as block-private.
		dict{"outboundTag": "block-dnsfilter", "ip": list{"0.0.0.0/32"}},
		dict{"outboundTag": "block-private", "ip": list{"geoip:private"}},
		dict{"outboundTag": "block-iran", "ip": list{"ext:geoip_IR.dat:ir"}},
		dict{"outboundTag": "block-malware", "ip": list{"ext:geoip_IR.dat:phishing", "ext:geoip_IR.dat:malware"}},
	)

	dns := ""
	switch c := e.Get("CUSTOM_DNS", "default"); {
	case c == "default":
	case c == "cf":
		dns = cfDNS
	case c == "controld":
		dns = controldDNS
	case strings.HasPrefix(c, "https+local://"), strings.HasPrefix(c, "quic+local://"):
		dns = c
	default:
		// a plain UDP resolver, which must be an IPv4 address
		if a, err := netip.ParseAddr(c); err == nil && a.Is4() {
			dns = c
		} else {
			logx.Warn("CUSTOM_DNS isn't a supported format, using the default DNS", "value", c)
		}
	}

	// WARP: "warp" gives every inbound its own tunnel; "warp-selective" keeps
	// one shared tunnel and sends only WARP_DOMAINS through it.
	tags := make([]string, len(ibs))
	for i, ib := range ibs {
		tags[i] = ib.x["tag"].(string)
	}
	mode := e.Get("XRAY_OUTBOUND", "direct")
	var domains []string
	for _, d := range strings.Split(e["WARP_DOMAINS"], ",") {
		if d = strings.TrimSpace(d); d != "" {
			domains = append(domains, d)
		}
	}
	if mode == "warp-selective" && len(domains) == 0 {
		logx.Warn("WARP_DOMAINS is empty, using the direct outbound instead of warp-selective")
		mode = "direct"
	}
	selective := mode == "warp-selective"
	var warps []Warp
	if mode == "warp" || selective {
		n := len(tags)
		if selective {
			n = 1
		}
		ws, err := in.Warps(n)
		if err == nil && len(ws) < n {
			err = fmt.Errorf("got %d WARP accounts, need %d", len(ws), n)
		}
		if err != nil {
			logx.Warn("WARP registration failed, using the direct outbound for now", "error", err)
		} else {
			warps = ws[:n]
			logx.Info("WARP ready", "tunnels", n)
		}
	}
	direct := dict{"tag": "direct", "protocol": "freedom", "streamSettings": dict{"sockopt": dict{"domainStrategy": "UseIPv4"}}}
	outbounds := list{direct}
	if len(warps) > 0 {
		var wg list
		for i, w := range warps {
			wg = append(wg, warpOutbound(i, w))
		}
		// The rules go after the block rules, so those still win. Unmatched
		// traffic takes the first outbound, so direct leads in selective mode.
		if selective {
			if len(tags) > 0 {
				rules = append(rules, dict{"inboundTag": tags, "domain": domains, "outboundTag": "warp0"})
			}
			outbounds = append(outbounds, wg...)
		} else {
			for i, t := range tags {
				rules = append(rules, dict{"inboundTag": list{t}, "outboundTag": fmt.Sprintf("warp%d", i)})
			}
			outbounds = append(wg, direct)
		}
	}
	// All of them always, even unused ones, so the stats series don't come and go.
	for _, t := range []string{"block-dnsfilter", "block-private", "block-iran", "block-ads", "block-torrent", "block-malware", "block-ports"} {
		outbounds = append(outbounds, dict{"tag": t, "protocol": "blackhole", "settings": dict{}})
	}

	loglevel := "warning"
	if e.On("DEBUG") {
		loglevel = "debug"
	}
	var assets list
	for _, f := range GeoFiles {
		assets = append(assets, dict{"url": f[1], "file": f[0]})
	}
	r.Xray = dict{
		"log": dict{"access": env.XrayAccessLog, "error": env.XrayErrorLog, "loglevel": loglevel, "dnsLog": e.On("DEBUG")},
		// AsIs never matched ip rules against a domain, so anything aimed at
		// the LAN or 169.254.169.254 walked through. IPIfNonMatch is no good
		// either: the inboundTag warp rules always match, so its second pass
		// never runs.
		"routing":   dict{"domainStrategy": "IPOnDemand", "rules": rules},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"policy": dict{
			"levels": dict{"0": dict{"statsUserDownlink": true, "statsUserUplink": true}},
			"system": dict{"statsInboundDownlink": true, "statsInboundUplink": true},
		},
		"api":   dict{"tag": "api", "services": list{"HandlerService", "LoggerService", "StatsService"}},
		"stats": dict{},
		// xray refreshes the geo lists in place, one file at a time, and rolls
		// back when a reload fails.
		"geodata": dict{"cron": "0 4 * * *", "outbound": "direct", "assets": assets},
	}
	if dns != "" {
		r.Xray["dns"] = dict{"servers": list{dns}, "queryStrategy": "UseIPv4"}
	}

	if len(tags) == 0 {
		logx.Error("No inbounds are active, clients can't connect", "hint", "check the Cloudflare settings, TLS cert and XRAY_INBOUNDS")
	} else {
		logx.Info("Inbounds ready", "tags", strings.Join(tags, ","))
	}
	// cdn links need the cdn name
	for _, ib := range ibs {
		if ib.cdn && r.Subdomain != "" {
			r.Links = append(r.Links, ib.link)
		}
	}
	for _, ib := range ibs {
		if !ib.cdn {
			r.Links = append(r.Links, ib.link)
		}
	}
	return r, nil
}

var pathRE = regexp.MustCompile(`path=[^&#]+`)

// inbounds expands inbounds.json into the configured inbounds, with the
// values filled in, the socket options set and the replicas made.
func inbounds(in Input, id, sub, direct string) ([]inbound, error) {
	var defs []struct {
		Name       string `json:"name"`
		Link       string `json:"link"`
		Cloudflare bool   `json:"cloudflare"`
		Inbound    dict   `json:"inbound"`
	}
	if err := json.Unmarshal(inboundsJSON, &defs); err != nil {
		return nil, err
	}
	counts := inboundCounts(in.Env)
	fm := dumps(rawHTTPMask(id, direct))
	vars := templateVars(in, id, sub, direct, fm)
	if _, ok := counts["vless-xdns-direct"]; ok {
		resolvers := parseResolvers(in.Env.Get("XDNS_RESOLVERS", xdnsResolvers))
		if in.XDNSName == "" || len(resolvers) == 0 {
			logx.Warn("Skipped vless-xdns-direct, it needs its NS record and a udp resolver")
			delete(counts, "vless-xdns-direct")
		} else {
			// XDNS ignores the link's address and sends only to its resolvers,
			// so the first one fills that slot.
			vars["xdns_resolver"] = strings.TrimPrefix(resolvers[0], "udp://")
			vars["xdns_client_mtu"] = strconv.Itoa(xdnsClientMTU(in.XDNSName))
			vars["xdns_fm"] = quote(dumps(xdnsClientMask(in.XDNSName, resolvers)))
		}
	}
	// The salamander password is IDENTIFIER, and xray checks its 4-byte
	// minimum only when it listens.
	if _, ok := counts["vless-xicmp-direct"]; ok && (!in.RawICMP || len(id) < 4) {
		logx.Warn("Skipped vless-xicmp-direct, it needs raw ICMP sockets for IPv4 and IPv6 and an IDENTIFIER of 4+ characters")
		delete(counts, "vless-xicmp-direct")
	}

	var ibs []inbound
	for _, d := range defs {
		count, ok := counts[d.Name]
		if !ok {
			continue
		}
		if noReplicas[d.Name] && count > 1 {
			logx.Warn("Inbound doesn't support replicas, using 1", "inbound", d.Name)
			count = 1
		}
		for i := 1; i <= count; i++ {
			x := subst(d.Inbound, vars).(dict)
			ss := x["streamSettings"].(dict)
			// xray disables TCP keepalive by default; dead peers leak sessions
			// (XTLS/Xray-core#6684). tcpUserTimeout covers peers that die
			// mid-send, where keepalive never fires. Both kill at ~3.5 min.
			so := dict{"tcpKeepAliveIdle": 60, "tcpKeepAliveInterval": 15, "tcpUserTimeout": 195000}
			if _, ok := fronted[d.Name]; ok {
				// xhttp and httpupgrade ignore X-Forwarded-For unless it's
				// trusted. Without it every client logs with Caddy's address
				// and the exporter's GeoIP goes blind.
				so["trustedXForwardedFor"] = list{"X-Forwarded-For"}
			}
			ss["sockopt"] = so
			switch d.Name {
			case "vless-raw-http-direct":
				var mask any
				json.Unmarshal([]byte(fm), &mask)
				ss["finalmask"] = mask
			case "vless-xdns-direct":
				// The server answers only TXT, which is also the client's
				// default. edns0 1232 lets one answer carry several mKCP
				// packets when the resolver allows it.
				ss["finalmask"] = dict{"udp": list{dict{"type": "xdns", "settings": dict{"domains": list{dict{
					"names": list{in.XDNSName}, "types": list{16}, "edns0": 1232,
				}}}}}}
			case "vless-xicmp-direct":
				ss["finalmask"] = dict{"udp": list{
					dict{"type": "salamander", "settings": dict{"password": id}},
					dict{"type": "xicmp", "settings": dict{}},
				}}
			}

			tag := fmt.Sprintf("%s-%d", x["tag"], i)
			x["tag"] = tag
			if _, ok := fronted[d.Name]; ok {
				x["listen"] = "@" + tag // Caddy reaches it over this abstract socket
			}
			// xray keeps per-user counters only for users with an email
			for _, u := range asList(asDict(x["settings"])["users"]) {
				u.(dict)["email"] = tag
			}
			suffix := fmt.Sprintf("/%d", i)
			if s := asDict(ss[pathKey[str(ss["network"])]]); s != nil {
				s["path"] = str(s["path"]) + suffix
			}
			link := pathRE.ReplaceAllStringFunc(subst(d.Link, vars).(string), func(m string) string {
				p := strings.TrimPrefix(m, "path=")
				if u, err := url.PathUnescape(p); err == nil {
					p = u
				}
				return "path=" + quote(p+suffix)
			})
			if h := strings.Index(link, "#"); h >= 0 && h < len(link)-1 {
				link += fmt.Sprintf("-%d", i)
			}
			// Left unfilled above so the download path gets this replica's suffix.
			if strings.Contains(link, "$xhttp_cdn_extra") {
				xs := asDict(ss["xhttpSettings"])
				link = strings.ReplaceAll(link, "$xhttp_cdn_extra", cdnExtra(str(xs["host"])+":8880", str(xs["path"]), cmp.Or(direct, in.ServerIP)))
			}
			ibs = append(ibs, inbound{link, d.Cloudflare, x})
		}
		if count > 1 {
			logx.Info("Replicas configured", "inbound", d.Name, "count", count)
		}
	}
	return ibs, nil
}

// inboundCounts reads XRAY_INBOUNDS, name[:replicas],..., into replicas by name.
func inboundCounts(e env.Env) map[string]int {
	counts := map[string]int{}
	for _, s := range strings.Split(e.Get("XRAY_INBOUNDS", defaultInbounds), ",") {
		name, count, _ := strings.Cut(strings.TrimSpace(s), ":")
		n, err := strconv.ParseUint(count, 10, 16)
		if err != nil {
			n = 1
		}
		counts[name] = int(n)
	}
	return counts
}

// parseResolvers reads XDNS_RESOLVERS as udp://host:port entries. A bare
// host[:port] is udp, and the port is 53 unless it says otherwise. Anything
// else is skipped.
func parseResolvers(raw string) []string {
	var out []string
	for _, r := range strings.Split(raw, ",") {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		s := r
		if !strings.Contains(s, "://") {
			s = "udp://" + s
		}
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "udp" || u.Hostname() == "" {
			logx.Warn("Skipping XDNS resolver, only udp://host:port works", "resolver", r)
			continue
		}
		if u.Port() == "" {
			u.Host += ":53"
		}
		out = append(out, "udp://"+u.Host)
	}
	return out
}

// trackerHosts returns full: domain rules for the HTTPS and WebSocket
// trackers in a list of announce URLs.
func trackerHosts(text string) []string {
	var hosts []string
	for _, f := range strings.Fields(text) {
		u, err := url.Parse(f)
		if err != nil || u.Scheme != "https" && u.Scheme != "wss" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		// domain rules never match an IP address
		if _, err := netip.ParseAddr(h); err != nil && h != "" {
			hosts = append(hosts, "full:"+h)
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// templateVars returns the values that fill inbounds.json's templates. fm is
// the raw-http mask's JSON.
func templateVars(in Input, id, sub, direct, fm string) map[string]string {
	e := in.Env
	// Keys derive from IDENTIFIER, so links survive redeploys without any
	// saved key material.
	realityKey, realityPub := x25519(id + ":reality")
	encKey, encPub := x25519(id + ":vless-enc")
	// VLESS Encryption: random hides the handshake key and every record
	// header, and xray's stock padding blends in with most nodes. The server
	// keeps the private key, the links carry the public one and use 0rtt.
	const padding = "100-111-1111.75-0-111.50-0-3333"
	// The raw-http client pads as little as xray allows, like a video GET;
	// the server sends one bigger burst, like the start of a download.
	const rawDecPadding, rawEncPadding = "100-1200-3000.0-0-0.80-1000-8000", "100-35-300"
	uid, _ := uuid.ParseString(id) // xray uuid -i
	return map[string]string{
		"config_id":          id,
		"config_uuid":        uid.String(),
		"cf_clean_ip_domain": e.Get("CF_CLEAN_IP_DOMAIN", "npmjs.com"),
		"proxy_path":         e.Get("PROXY_PATH", "compass"),
		"cert_file":          in.CertFile,
		"fallback":           "@" + FallbackSocket,
		"host_ip":            in.HostIP,
		"key_file":           in.KeyFile,
		"server_ip":          in.ServerIP,
		"direct_subdomain":   direct,
		"subdomain":          sub,
		// REALITY borrows the decoy site, a real TLS 1.3 + X25519 site.
		"reality_private_key":           realityKey,
		"reality_public_key":            realityPub,
		"reality_sni":                   e.Get("FAKE_WEBSITE", "www.divar.ir"),
		"vless_enc_decryption":          "mlkem768x25519plus.random.600s." + padding + "." + encKey,
		"vless_enc_encryption":          "mlkem768x25519plus.random.0rtt." + padding + "." + encPub,
		"vless_enc_decryption_raw_http": "mlkem768x25519plus.random.600s." + rawDecPadding + "." + encKey,
		"vless_enc_encryption_raw_http": "mlkem768x25519plus.random.0rtt." + rawEncPadding + "." + encPub,
		"xhttp_extra":                   quote(dumps(xhttpClient(sub, "https"))),
		"xhttp_direct_extra":            quote(dumps(xhttpClient(direct+":8880", "http"))),
		"raw_http_fm":                   quote(fm),
		"xicmp_fm":                      quote(dumps(xicmpClientMask(id))),
	}
}

// x25519 is `xray x25519 -i` on sha256(seed). xray clamps the private key it
// prints.
func x25519(seed string) (priv, pub string) {
	k := sha256.Sum256([]byte(seed))
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	key, _ := ecdh.X25519().NewPrivateKey(k[:])
	return base64.RawURLEncoding.EncodeToString(k[:]), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

var varRE = regexp.MustCompile(`(?i)\$(\$|[_a-z][_a-z0-9]*|\{[_a-z][_a-z0-9]*\})`)

// subst replaces $name and ${name} with vars in every string in v, keeps
// unknown names as they are and turns $$ into $. It returns a copy.
func subst(v any, vars map[string]string) any {
	switch v := v.(type) {
	case dict:
		d := dict{}
		for k, x := range v {
			d[k] = subst(x, vars)
		}
		return d
	case list:
		l := make(list, len(v))
		for i, x := range v {
			l[i] = subst(x, vars)
		}
		return l
	case string:
		return varRE.ReplaceAllStringFunc(v, func(m string) string {
			if m == "$$" {
				return "$"
			}
			if s, ok := vars[strings.Trim(m[1:], "{}")]; ok {
				return s
			}
			return m
		})
	}
	return v
}

// certUsable reports whether the certificate and key files exist and the
// certificate hasn't expired.
func certUsable(cert, key string) bool {
	b, err := os.ReadFile(cert)
	if _, kerr := os.Stat(key); err != nil || kerr != nil {
		return false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return true
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return true
	}
	switch left := time.Until(c.NotAfter); {
	case left < 0:
		logx.Error("TLS cert expired, skipping its inbounds", "hint", "renewal is failing, check the Cloudflare token", "cert", cert, "not_after", c.NotAfter.Format(time.RFC3339))
		return false
	case left < 14*24*time.Hour:
		logx.Warn("TLS cert expires soon, renewal may be failing", "cert", cert, "days_left", int(left.Hours()/24))
	}
	return true
}

func asDict(v any) dict { d, _ := v.(dict); return d }
func asList(v any) list { l, _ := v.(list); return l }
func str(v any) string  { s, _ := v.(string); return s }
