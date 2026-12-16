package config

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The links carry JSON in their extra= and fm= params. Its keys keep a fixed
// order, so the same config always gives the same links.

// odict is a JSON object that keeps its key order.
type odict []kv

type kv struct {
	k string
	v any
}

// set sets k to v. A key that's already there keeps its place.
func (o odict) set(k string, v any) odict {
	for i := range o {
		if o[i].k == k {
			o[i].v = v
			return o
		}
	}
	return append(o, kv{k, v})
}

func (o odict) MarshalJSON() ([]byte, error) {
	b := []byte{'{'}
	for i, f := range o {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, dumps(f.k)+":"+dumps(f.v)...)
	}
	return append(b, '}'), nil
}

// dumps is json.dumps(v, separators=(",", ":")). Unlike json.Marshal it
// leaves <, > and & alone.
func dumps(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

// quote is urllib's quote(s, safe="").
func quote(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// xhttpKeys are the client xhttp settings in the links' extra. The padding,
// session and seq keys must match the inbound's xhttpSettings or the server
// rejects the request. 32 hex is a common session cookie shape.
var xhttpKeys = odict{
	{"xPaddingObfsMode", true},
	{"xPaddingPlacement", "cookie"},
	{"xPaddingMethod", "tokenish"},
	{"xPaddingKey", "pref"},
	{"sessionIDPlacement", "cookie"},
	{"sessionIDKey", "sid"},
	{"sessionIDTable", "hex"},
	{"sessionIDLength", "32-32"},
	{"seqPlacement", "cookie"},
	{"seqKey", "rev"},
	// Tops out at the server's default scMaxEachPostBytes, since xray 413s
	// bigger posts.
	{"scMaxEachPostBytes", "500000-1000000"},
	{"scMinPostsIntervalMs", "20-40"},
}

// chrome is the Chrome stable major in the xhttp link headers, bumped by
// hand. The raw-http mask keeps its own version on purpose, since the
// server checks that one.
const chrome = 158

// xhttpClient is Chrome on Windows doing a same-origin fetch(). Any
// User-Agent turns off xray's own browser headers, so the whole set lives
// here. Chrome sends br, zstd, the client hints, Sec-Fetch-* and Priority
// only over https.
func xhttpClient(host, scheme string, more ...kv) odict {
	h := odict{
		{"User-Agent", fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36", chrome)},
		{"Accept", "*/*"},
		{"Accept-Encoding", "gzip, deflate"},
		{"Accept-Language", "en-US,en;q=0.9,fa;q=0.8"},
		{"Referer", scheme + "://" + host + "/"},
	}
	if scheme == "https" {
		h = append(h.set("Accept-Encoding", "gzip, deflate, br, zstd"), odict{
			{"Sec-CH-UA", secCHUA(chrome)},
			{"Sec-CH-UA-Mobile", "?0"},
			{"Sec-CH-UA-Platform", `"Windows"`},
			{"Sec-Fetch-Site", "same-origin"},
			{"Sec-Fetch-Mode", "cors"},
			{"Sec-Fetch-Dest", "empty"},
			{"Priority", "u=1, i"},
		}...)
	}
	return append(slices.Clone(xhttpKeys), kv{"headers", append(h, more...)})
}

// secCHUA is Chromium's GREASE brand list, which it shuffles by major version.
func secCHUA(v int) string {
	g := " (:-./);=?_"
	brands := []string{
		fmt.Sprintf(`"Not%cA%cBrand";v="%s"`, g[v%11], g[(v+1)%11], []string{"8", "99", "24"}[v%3]),
		fmt.Sprintf(`"Chromium";v="%d"`, v),
		fmt.Sprintf(`"Google Chrome";v="%d"`, v),
	}
	order := [6][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}[v%6]
	out := make([]string, 3)
	for i, p := range order {
		out[p] = brands[i]
	}
	return strings.Join(out, ", ")
}

// cdnExtra is the xhttp cdn link's extra, quoted. Uploads go through
// Cloudflare as small posts on fresh connections, and downloads go straight
// to the server on 8880; Caddy sends both to the same inbound.
func cdnExtra(host, path, downloadAddr string) string {
	x := xhttpClient(host, "http", kv{"Connection", "close"}).
		set("scMaxEachPostBytes", 20000).
		set("scMinPostsIntervalMs", 10).
		set("xmux", odict{{"hMaxRequestTimes", 1}, {"cMaxReuseTimes", 1}})
	// The download builds its requests only from the inner xhttpSettings, so
	// the server-matched keys go in again. No headers there, to keep the
	// link short (xray then sends its own set).
	var inner odict
	for _, f := range xhttpKeys {
		if !strings.HasPrefix(f.k, "sc") {
			inner = append(inner, f)
		}
	}
	x = append(x, kv{"downloadSettings", odict{
		{"address", downloadAddr},
		{"port", 8880},
		{"network", "xhttp"},
		{"security", "none"},
		{"xhttpSettings", append(inner, kv{"path", path}, kv{"host", host})},
		// Some clients copy the upload's sockopt onto the download unless it
		// has its own.
		{"sockopt", odict{}},
	}})
	return quote(dumps(x))
}

// xdnsClientMask is the client's XDNS finalmask for vless-xdns-direct's fm=:
// the tunnel name and the resolvers that carry its queries.
func xdnsClientMask(name string, resolvers []string) odict {
	return odict{{"udp", list{odict{{"type", "xdns"}, {"settings", odict{
		{"domains", list{odict{{"names", list{name}}, {"edns0", 1232}}}},
		{"resolvers", list{odict{{"addrs", resolvers}}}},
	}}}}}}
}

// xicmpPassword is vless-xicmp-direct's salamander password. It comes from
// the seed, so both sides keep it across redeploys.
func xicmpPassword(seed string) string {
	h := sha256.Sum256([]byte(seed + ":xicmp"))
	return hex.EncodeToString(h[:12])
}

// xicmpClientMask is the client's finalmask for vless-xicmp-direct's fm=.
// dgram uses the unprivileged ping socket, which is all a phone has.
func xicmpClientMask(seed string) odict {
	return odict{{"udp", list{
		odict{{"type", "salamander"}, {"settings", odict{{"password", xicmpPassword(seed)}}}},
		odict{{"type", "xicmp"}, {"settings", odict{{"dgram", true}}}},
	}}}
}

// xdnsClientMTU is the largest mKCP packet that fits in one XDNS query under
// the tunnel name. It's the math in xray's xdns/domain.go with the default
// lenLimit 255 and labelLimit 63: base32 labels fill the rest of the name,
// less the 12-byte XDNS header and 4 spare. A bigger packet is split across
// queries, and losing any one of them loses the whole packet.
func xdnsClientMTU(name string) int {
	labels, left := (253-len(name))/64, (253-len(name))%64
	return (labels*63+max(left-1, 0))*5/8 - 16
}

// rawHTTPMask is the header-custom finalmask for vless-raw-http-direct: the
// client sends a GET for an MP4 and the server answers 206 with the first
// bytes of the file.
//
// Path, file and sizes come from the seed, so every node looks different but
// keeps its values across redeploys. Both sides must hold the same mask, so
// the link carries it in fm=. The server checks the client's bytes exactly,
// item by item; a probe that differs gets the nginx-style 404.
func rawHTTPMask(seed, host string) odict {
	h := sha256.Sum256([]byte(seed + ":raw-http"))
	pick := func(i int, xs ...string) string { return xs[int(h[i])%len(xs)] }
	num := func(i, lo, hi int) int { return lo + int(binary.BigEndian.Uint32(h[i:])%uint32(hi-lo)) }

	folder := pick(0, "media", "videos", "static", "assets", "content", "files", "dl", "vod")
	name := pick(2, "clip", "intro", "promo", "lecture", "trailer", "episode", "teaser", "recap")
	res := pick(3, "480", "720", "1080")
	size := num(4, 60_000_000, 400_000_000)
	mtime := num(8, 1735689600, 1759190400) // 2025-01-01 .. 2025-09-30
	moov := num(12, 150_000, 900_000)
	lang := pick(16, "en-US,en;q=0.9", "en-GB,en;q=0.9", "en-US,en;q=0.9,fa;q=0.8", "de-DE,de;q=0.9,en;q=0.8")
	s := func(p string) odict { return odict{{"type", "str"}, {"packet", p}} }

	// Small first items, so a probe that differs early gets the 404 after a
	// few bytes instead of waiting for a long item to fill.
	clients := list{
		s("GET "), s("/" + folder + "/"), s(fmt.Sprintf("%02x/%s-%s.mp4?t=17", h[1], name, res)),
		// 11 random digits per connection, so the query reads as a ms
		// timestamp; the server skips rand bytes instead of checking them.
		odict{{"rand", 11}, {"randRange", "48-57"}},
		s(" HTTP/1.1\r\n"), s("Host: " + host + "\r\n"), s("Connection: keep-alive\r\n"),
		s("User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36\r\n"),
		s("Accept-Encoding: identity;q=1, *;q=0\r\n"), s("Accept: */*\r\n"),
		s("Referer: http://" + host + "/\r\n"), s("Accept-Language: " + lang + "\r\n"),
		s("Range: bytes=0-\r\n"), s("\r\n"),
	}
	// nginx's ETag is hex mtime-size. After the headers come an MP4 ftyp box
	// and an mdat box header, so the encrypted VLESS bytes read as video data.
	servers := list{
		s(fmt.Sprintf("HTTP/1.1 206 Partial Content\r\nServer: nginx\r\nContent-Type: video/mp4\r\n"+
			"Content-Length: %d\r\nLast-Modified: %s\r\nConnection: keep-alive\r\nETag: \"%x-%x\"\r\n"+
			"Content-Range: bytes 0-%d/%d\r\n\r\n",
			size, time.Unix(int64(mtime), 0).UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"), mtime, size, size-1, size)),
		odict{{"type", "hex"}, {"packet", "000000206674797069736f6d0000020069736f6d69736f32617663316d703431"}},
		odict{{"type", "hex"}, {"packet", fmt.Sprintf("%08x6d646174", size-32-moov)}},
	}
	body := "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n" +
		"<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	errs := list{s(fmt.Sprintf("HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\n"+
		"Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body))}
	return odict{{"tcp", list{odict{
		{"type", "header-custom"},
		{"settings", odict{{"clients", list{clients}}, {"servers", list{servers}}, {"errors", list{errs}}}},
	}}}}
}
