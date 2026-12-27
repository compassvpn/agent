package config

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// odict keeps JSON key order, so the extra= and fm= params stay stable.
type odict []kv

type kv struct {
	k string
	v any
}

// set keeps an existing key in its place.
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

// Compact JSON that leaves <, > and & alone, unlike json.Marshal.
func dumps(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

// urllib's quote(s, safe="")
func quote(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// The padding, session and seq keys must match the inbound's xhttpSettings.
// 32 hex is a common session cookie shape.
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
	// Up to the server's default. xray 413s bigger posts.
	{"scMaxEachPostBytes", "500000-1000000"},
	{"scMinPostsIntervalMs", "20-40"},
}

// Chrome stable major for the xhttp headers, bumped by hand. The raw-http
// mask keeps its own, since the server checks it.
const chrome = 158

// Chrome on Windows doing a same-origin fetch(). Any User-Agent turns off
// xray's browser headers, so the whole set is here. Chrome sends br, zstd,
// client hints, Sec-Fetch-* and Priority only over https.
func xhttpClient(host, scheme string) odict {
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
	return append(slices.Clone(xhttpKeys), kv{"headers", h})
}

// Chromium's GREASE brand list, shuffled by major version.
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

// FirstRequest is a small GET that Cloudflare answers itself.
func FirstRequest(host string) string {
	return "GET /cdn-cgi/challenge-platform/scripts/jsd/main.js HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
}

// vless-xhttp-cdn's fm=: each connection opens with FirstRequest and skips the
// size bytes of its answer. The server needs no mask, since the request never
// reaches it.
func firstRequestMask(host string, size int) odict {
	return odict{{"tcp", list{odict{{"type", "header-custom"}, {"settings", odict{
		{"clients", list{list{odict{{"type", "str"}, {"packet", FirstRequest(host)}}}}},
		{"servers", list{list{odict{{"rand", size}}}}},
	}}}}}}
}

// The 32 characters XDNS encodes query names with, in an order set by id.
// Always has 0, 1, 8 and 9, which standard base32 lacks.
func xdnsAlphabet(id string) string {
	key := func(c byte) string {
		h := sha256.Sum256([]byte(id + ":xdns:" + string(c)))
		return string(h[:])
	}
	byKey := func(a, b byte) int { return strings.Compare(key(a), key(b)) }
	b := []byte("0189abcdefghijklmnopqrstuvwxyz234567")
	slices.SortFunc(b[4:], byKey)
	b = b[:32]
	slices.SortFunc(b, byKey)
	return string(b)
}

// vless-xdns-direct's fm=: the tunnel name, its alphabet and its resolvers.
func xdnsClientMask(name, alphabet string, resolvers []string) odict {
	return odict{{"udp", list{odict{{"type", "xdns"}, {"settings", odict{
		{"domains", list{odict{{"names", list{name}}, {"edns0", 1232}, {"alphabet", alphabet}}}},
		{"resolvers", list{odict{{"addrs", resolvers}}}},
	}}}}}}
}

// vless-xicmp-direct's fm=. The password is the user ID the link already
// carries. dgram uses the unprivileged ping socket, all a phone has.
func xicmpClientMask(id string) odict {
	return odict{{"udp", list{
		odict{{"type", "salamander"}, {"settings", odict{{"password", id}}}},
		odict{{"type", "xicmp"}, {"settings", odict{{"dgram", true}}}},
	}}}
}

// The largest mKCP packet that fits one XDNS query under name, per xray's
// xdns/domain.go defaults. A bigger one is split, and losing any part loses
// the packet.
func xdnsClientMTU(name string) int {
	labels, left := (253-len(name))/64, (253-len(name))%64
	return (labels*63+max(left-1, 0))*5/8 - 16
}

// vless-raw-http-direct's mask: a GET for an MP4 answered with a 206. Values
// come from the seed, so nodes differ but survive redeploys. A probe that
// differs from the client's bytes gets nginx's 404.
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

	// Small first items, so a bad probe gets the 404 after a few bytes.
	clients := list{
		s("GET "), s("/" + folder + "/"), s(fmt.Sprintf("%02x/%s-%s.mp4?t=17", h[1], name, res)),
		// 11 random digits read as a ms timestamp. The server skips them.
		odict{{"rand", 11}, {"randRange", "48-57"}},
		s(" HTTP/1.1\r\n"), s("Host: " + host + "\r\n"), s("Connection: keep-alive\r\n"),
		s("User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36\r\n"),
		s("Accept-Encoding: identity;q=1, *;q=0\r\n"), s("Accept: */*\r\n"),
		s("Referer: http://" + host + "/\r\n"), s("Accept-Language: " + lang + "\r\n"),
		s("Range: bytes=0-\r\n"), s("\r\n"),
	}
	// nginx's ETag is hex mtime-size. The ftyp and mdat boxes make the VLESS
	// bytes read as video data.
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
