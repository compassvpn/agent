package config

import (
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

// XRAY_INBOUNDS when unset. The raw-http, xdns and xicmp inbounds are opt-in.
const defaultInbounds = "vless-hu-direct,vless-hu-cdn,vless-tcp-tls-direct,vless-tcp-reality-direct,vless-xhttp-reality-direct,vless-hu-tls-direct,vless-hu-tls-cdn,vless-xhttp-quic-direct,vless-xhttp-quic-cdn,vless-xhttp-tls-direct,vless-xhttp-tls-cdn,vless-xhttp-direct,vless-xhttp-cdn"

// Tor's exit policy plus telnet, adb, memcached and 2525. 465 and 587 stay
// open for mail clients.
const abusePorts = "23,25,119,135-139,445,563,1214,2525,4661-4666,5555,6346-6429,6699,6881-6999,11211"

const trackerSites = "geosite:category-public-tracker"

// setup fetches missing or week-old geo files, and xray refreshes them daily.
var GeoFiles = [][2]string{
	{"geoip.dat", "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat"},
	{"geosite.dat", "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat"},
}

const (
	cfDNS       = "https+local://security.cloudflare-dns.com/dns-query"
	controldDNS = "https+local://freedns.controld.com/no-ads-dating-drugs-gambling-malware-typo"
)

// XDNS_RESOLVERS when unset. Only udp:// works: https:// needs a tlsConfig,
// tcp:// is broken in xray 26.11.9 and older, and one bad entry stops the client.
const xdnsResolvers = "udp://8.8.8.8:53,udp://1.1.1.1:53"

// The inbounds Caddy fronts, with their port and route kind.
var fronted = map[string]struct {
	port int
	kind string
}{
	"vless-hu-direct":        {8080, "hu"},
	"vless-hu-cdn":           {8080, "hu"},
	"vless-hu-tls-direct":    {2053, "hu"},
	"vless-hu-tls-cdn":       {2053, "hu"},
	"vless-xhttp-direct":     {8880, "xhttp"},
	"vless-xhttp-cdn":        {8880, "xhttp"},
	"vless-xhttp-quic-cdn":   {8443, "xhttp_grpc"},
	"vless-xhttp-tls-direct": {8443, "xhttp_grpc"},
	"vless-xhttp-tls-cdn":    {8443, "xhttp_grpc"},
}

// These bind their own port, so they can't have replicas.
var noReplicas = map[string]bool{
	"vless-tcp-tls-direct":       true,
	"vless-tcp-reality-direct":   true,
	"vless-xhttp-reality-direct": true,
	"vless-xhttp-quic-direct":    true,
	"vless-raw-http-direct":      true,
	"vless-xdns-direct":          true,
	"vless-xicmp-direct":         true, // it takes every echo request
}

var pathKey = map[string]string{"ws": "wsSettings", "httpupgrade": "httpupgradeSettings", "xhttp": "xhttpSettings"}

// An inbounds.json entry or one of its replicas.
type inbound struct {
	link string
	cdn  bool // "cloudflare" in inbounds.json
	x    dict // the xray inbound
}

// haveCert says whether the direct name's cert is usable.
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
	// TLS inbounds fail `xray -test` without the cert.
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

	// One tag per category so the stats show what got dropped. Domain and port
	// rules go first so they skip IPOnDemand's DNS lookup.
	rules := list{
		dict{"inboundTag": list{"doko"}, "outboundTag": "api"},
		dict{"outboundTag": "block-private", "domain": list{"geosite:private"}},
		dict{"outboundTag": "block-iran", "domain": list{`regexp:.*\.ir$`, `regexp:.*\.xn--mgba3a4f16a$`, "geosite:ir"}},
		dict{"outboundTag": "block-torrent", "protocol": list{"bittorrent"}},
		dict{"outboundTag": "block-ads", "domain": list{"geosite:category-ads-all"}},
		dict{"outboundTag": "block-malware", "domain": list{"geosite:malware", "geosite:phishing", "geosite:cryptominers"}},
	}
	if e.On("ANTI_ABUSE") {
		// The HTTP sniffer puts the path in :path, which catches tracker announces.
		rules = append(rules, dict{"outboundTag": "block-torrent", "attrs": dict{":path": "info_hash="}})
		// HTTPS trackers go by name. xray won't start with a code geosite.dat lacks.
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
		// ControlD answers 0.0.0.0 for blocked names. Catch it before geoip:private.
		dict{"outboundTag": "block-dnsfilter", "ip": list{"0.0.0.0/32"}},
		dict{"outboundTag": "block-private", "ip": list{"geoip:private"}},
		dict{"outboundTag": "block-iran", "ip": list{"geoip:ir"}},
		dict{"outboundTag": "block-malware", "ip": list{"geoip:phishing", "geoip:malware"}},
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
		// plain UDP, IPv4 only
		if a, err := netip.ParseAddr(c); err == nil && a.Is4() {
			dns = c
		} else {
			logx.Warn("CUSTOM_DNS isn't a supported format, using the default DNS", "value", c)
		}
	}

	// warp: one tunnel per inbound. warp-selective: one shared tunnel for
	// WARP_DOMAINS only.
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
		// After the block rules so those win. Unmatched traffic takes the first
		// outbound, so direct leads in selective mode.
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
	// Blocked TCP closes at once. Blocked UDP is held and dropped for a while, or
	// each new packet would open another connection.
	firewall := list{
		dict{"action": "block", "network": "udp", "delay": "10-30", "logLevel": "none"},
		dict{"action": "block", "delay": 0, "logLevel": "none"},
	}
	// Always all of them, so stats series don't come and go.
	for _, t := range []string{"block-dnsfilter", "block-private", "block-iran", "block-ads", "block-torrent", "block-malware", "block-ports"} {
		outbounds = append(outbounds, dict{"tag": t, "protocol": "freedom", "settings": dict{"firewall": firewall}})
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
		// AsIs let domains for the LAN or 169.254.169.254 past the ip rules, and
		// IPIfNonMatch never gets a second pass since the warp rules always match.
		"routing":   dict{"domainStrategy": "IPOnDemand", "rules": rules},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"policy": dict{
			"levels": dict{"0": dict{"statsUserDownlink": true, "statsUserUplink": true}},
			"system": dict{"statsInboundDownlink": true, "statsInboundUplink": true},
		},
		"api":   dict{"tag": "api", "services": list{"HandlerService", "LoggerService", "StatsService"}},
		"stats": dict{},
		// Refreshed in place and rolled back if a reload fails.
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

// inbounds fills in inbounds.json, sets socket options and makes replicas.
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
			// XDNS only sends to its resolvers, so the first fills the link's address.
			vars["xdns_resolver"] = strings.TrimPrefix(resolvers[0], "udp://")
			vars["xdns_client_mtu"] = strconv.Itoa(xdnsClientMTU(in.XDNSName))
			vars["xdns_fm"] = quote(dumps(xdnsClientMask(in.XDNSName, xdnsAlphabet(id), resolvers)))
		}
	}
	if _, ok := counts["vless-xhttp-cdn"]; ok && sub != "" {
		// The clean domain's name if its answer has a fixed size, or the node's.
		addr := vars["cf_clean_ip_domain"] + ":8880"
		host := vars["cf_clean_ip_domain"]
		size, err := in.AnswerSize(addr, host)
		if err != nil {
			logx.Debug("The clean domain's answer doesn't fit the first request", "host", host, "error", err)
			host = sub + ":8880"
			size, err = in.AnswerSize(addr, host)
		}
		if err != nil {
			logx.Warn("Left the first request out of the vless-xhttp-cdn link", "host", host, "error", err)
		} else {
			vars["xhttp_cdn_fm"] = "&fm=" + quote(dumps(firstRequestMask(host, size)))
		}
	}
	// salamander needs 4+ bytes, which xray checks only when it listens.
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
			// Without keepalive dead peers leak sessions (XTLS/Xray-core#6684).
			// tcpUserTimeout catches peers that die mid-send. Both give up at ~3.5 min.
			so := dict{"tcpKeepAliveIdle": 60, "tcpKeepAliveInterval": 15, "tcpUserTimeout": 195000}
			if _, ok := fronted[d.Name]; ok {
				// Otherwise every client logs as Caddy and the exporter's GeoIP
				// goes blind.
				so["trustedXForwardedFor"] = list{"X-Forwarded-For"}
			}
			ss["sockopt"] = so
			switch d.Name {
			case "vless-raw-http-direct":
				var mask any
				json.Unmarshal([]byte(fm), &mask)
				ss["finalmask"] = mask
			case "vless-xdns-direct":
				// TXT only, the client's default. edns0 1232 lets one answer
				// carry several mKCP packets.
				ss["finalmask"] = dict{"udp": list{dict{"type": "xdns", "settings": dict{"domains": list{dict{
					"names": list{in.XDNSName}, "types": list{16}, "edns0": 1232, "alphabet": xdnsAlphabet(id),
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
			ibs = append(ibs, inbound{link, d.Cloudflare, x})
		}
		if count > 1 {
			logx.Info("Replicas configured", "inbound", d.Name, "count", count)
		}
	}
	return ibs, nil
}

// XRAY_INBOUNDS (name[:replicas],...) as replicas by name.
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

// XDNS_RESOLVERS as udp://host:port. A bare host[:port] is udp, port 53 by
// default. Anything else is skipped.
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

// full: rules for the https and wss trackers in a list of announce URLs.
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

// The values for inbounds.json's templates. fm is the raw-http mask's JSON.
func templateVars(in Input, id, sub, direct, fm string) map[string]string {
	e := in.Env
	// Keys derive from IDENTIFIER, so links survive redeploys without saved keys.
	realityKey, realityPub := x25519(id + ":reality")
	encKey, encPub := x25519(id + ":vless-enc")
	// VLESS Encryption's random mode hides the handshake key and record headers.
	// Stock padding blends in with most nodes.
	const padding = "100-111-1111.75-0-111.50-0-3333"
	// raw-http: minimal client padding like a video GET, one big server burst
	// like a download start.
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
		// REALITY borrows the decoy, a real TLS 1.3 + X25519 site.
		"reality_private_key":           realityKey,
		"reality_public_key":            realityPub,
		"reality_sni":                   e.Get("FAKE_WEBSITE", "www.divar.ir"),
		"vless_enc_decryption":          "mlkem768x25519plus.random.600s." + padding + "." + encKey,
		"vless_enc_encryption":          "mlkem768x25519plus.random.0rtt." + padding + "." + encPub,
		"vless_enc_decryption_raw_http": "mlkem768x25519plus.random.600s." + rawDecPadding + "." + encKey,
		"vless_enc_encryption_raw_http": "mlkem768x25519plus.random.0rtt." + rawEncPadding + "." + encPub,
		"xhttp_extra":                   quote(dumps(xhttpClient(sub, "https"))),
		"xhttp_cdn_extra":               quote(dumps(xhttpClient(sub+":8880", "http"))),
		"xhttp_cdn_fm":                  "", // set once the answer's size is known
		"xhttp_direct_extra":            quote(dumps(xhttpClient(direct+":8880", "http"))),
		"raw_http_fm":                   quote(fm),
		"xicmp_fm":                      quote(dumps(xicmpClientMask(id))),
	}
}

// `xray x25519 -i` on sha256(seed), clamped as xray prints it.
func x25519(seed string) (priv, pub string) {
	k := sha256.Sum256([]byte(seed))
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	key, _ := ecdh.X25519().NewPrivateKey(k[:])
	return base64.RawURLEncoding.EncodeToString(k[:]), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

var varRE = regexp.MustCompile(`(?i)\$(\$|[_a-z][_a-z0-9]*|\{[_a-z][_a-z0-9]*\})`)

// subst returns a copy of v with $name and ${name} filled from vars, $$ as $,
// and unknown names kept.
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

// certUsable: both files exist and the cert hasn't expired.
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
