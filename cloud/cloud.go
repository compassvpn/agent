// Package cloud talks to Cloudflare DNS, WARP and the public IP lookups.
package cloud

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/compassvpn/agent/config"
	"github.com/compassvpn/agent/logx"
)

const (
	cfAPI     = "https://api.cloudflare.com/client/v4"
	warpAPI   = "https://api.cloudflareclient.com/v0a1922/reg"
	warpDelay = 2 * time.Second // between two registrations
)

// The lookups and the JSON keys of their answers.
var ipAPIs = []struct{ url, ip, country string }{
	{"https://ipinfo.io/json", "ip", "country"},
	{"https://reallyfreegeoip.org/json/", "ip", "country_name"},
	{"https://api.ipify.org?format=json", "ip", "country"},
}

// IPv4 only and no proxy: records and links are IPv4, and a lookup over IPv6
// gives the wrong address on a dual-stack host.
var client = func() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp4", addr)
	}
	return &http.Client{Transport: t, Timeout: 30 * time.Second}
}()

// An A record the agent owns, under its full name.
type Record struct {
	Name    string
	IP      string
	Proxied bool
}

func ZoneName(ctx context.Context, token, zoneID string) (string, error) {
	var zone struct{ Name string }
	err := cf(ctx, token, "GET", "/zones/"+zoneID, nil, &zone)
	return zone.Name, err
}

// EnsureRecords never touches other records.
func EnsureRecords(ctx context.Context, token, zoneID string, recs []Record) error {
	path := "/zones/" + zoneID + "/dns_records"
	for _, r := range recs {
		var found []dnsRecord
		if err := cf(ctx, token, "GET", path+"?type=A&name="+url.QueryEscape(r.Name), nil, &found); err != nil {
			return err
		}
		if slices.ContainsFunc(found, func(f dnsRecord) bool { return f.Content == r.IP && f.Proxied == r.Proxied }) {
			continue
		}
		var err error
		if len(found) == 0 {
			err = cf(ctx, token, "POST", path, map[string]any{"type": "A", "name": r.Name, "content": r.IP, "ttl": 1, "proxied": r.Proxied}, nil)
		} else {
			err = cf(ctx, token, "PATCH", path+"/"+found[0].ID, map[string]any{"content": r.IP, "proxied": r.Proxied}, nil)
		}
		if err != nil {
			return err
		}
		logx.Info("Set DNS record", "name", r.Name, "ip", r.IP, "proxied", r.Proxied)
	}
	return nil
}

// EnsureNS returns the one-letter name that points to host, or claims the
// first free one from c on. It never changes other records.
func EnsureNS(ctx context.Context, token, zoneID, zone, host string) (string, error) {
	path := "/zones/" + zoneID + "/dns_records"
	var recs []dnsRecord
	if err := cf(ctx, token, "GET", path+"?per_page=5000", nil, &recs); err != nil {
		return "", err
	}
	free := ""
	for l := 'c'; l <= 'z'; l++ {
		name, used := string(l)+"."+zone, false
		for _, r := range recs {
			if r.Name == name && r.Type == "NS" && strings.EqualFold(r.Content, host) {
				return name, nil
			}
			used = used || r.Name == name || strings.HasSuffix(r.Name, "."+name)
		}
		if !used && free == "" {
			free = name
		}
	}
	if free == "" {
		return "", errors.New("every one-letter name from c to z is taken")
	}
	if err := cf(ctx, token, "POST", path, map[string]any{"type": "NS", "name": free, "content": host, "ttl": 1}, nil); err != nil {
		return "", err
	}
	logx.Info("Set DNS record", "name", free, "ns", host)
	return free, nil
}

type dnsRecord struct {
	ID      string
	Name    string
	Type    string
	Content string
	Proxied bool
}

func cf(ctx context.Context, token, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, cfAPI+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	var resp struct{ Result json.RawMessage }
	if err := call(req, &resp); err != nil || out == nil {
		return err
	}
	return json.Unmarshal(resp.Result, out)
}

// Warps reuses the accounts saved in path and registers the rest.
func Warps(ctx context.Context, path string, n int) ([]config.Warp, error) {
	var warps []config.Warp
	if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &warps) != nil {
		logx.Warn("Couldn't read the saved WARP accounts, registering new ones", "path", path)
		warps = nil
	}
	added := 0
	for ; len(warps) < n; added++ {
		if added > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(warpDelay):
			}
		}
		w, err := register(ctx)
		if err != nil {
			return nil, err
		}
		// Saved after each, so a failure halfway keeps what's done.
		warps = append(warps, w)
		b, _ := json.MarshalIndent(warps, "", "  ")
		if err := os.WriteFile(path+".tmp", b, 0600); err != nil {
			return nil, err
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			return nil, err
		}
	}
	if added > 0 {
		logx.Info("WARP registered", "new", added, "accounts", n)
	}
	return warps[:n], nil
}

func register(ctx context.Context) (config.Warp, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return config.Warp{}, err
	}
	body, _ := json.Marshal(map[string]any{
		"key":          base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		"install_id":   "",
		"warp_enabled": true,
		"tos":          time.Now().UTC().Format("2006-01-02T15:04:05.000-07:00"),
		"type":         "Android",
		"locale":       "en_US",
	})
	req, err := http.NewRequestWithContext(ctx, "POST", warpAPI, bytes.NewReader(body))
	if err != nil {
		return config.Warp{}, err
	}
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.3-1922")
	req.Header.Set("Content-Type", "application/json")
	var resp struct {
		Config struct {
			ClientID string `json:"client_id"`
			Peers    []struct {
				PublicKey string `json:"public_key"`
			}
			Interface struct {
				Addresses struct{ V4, V6 string }
			}
		}
	}
	if err := call(req, &resp); err != nil {
		return config.Warp{}, fmt.Errorf("WARP registration: %w", err)
	}
	c := resp.Config
	w := config.Warp{
		PrivateKey: base64.StdEncoding.EncodeToString(key.Bytes()),
		PeerKey:    "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", // WARP's usual peer, when the answer has none
	}
	for _, a := range []string{c.Interface.Addresses.V4, c.Interface.Addresses.V6} {
		if a != "" {
			w.Addresses = append(w.Addresses, a)
		}
	}
	if len(w.Addresses) == 0 {
		return config.Warp{}, errors.New("WARP registration gave no addresses")
	}
	if len(c.Peers) > 0 && c.Peers[0].PublicKey != "" {
		w.PeerKey = c.Peers[0].PublicKey
	}
	// The client id is the reserved bytes. xray takes exactly 3.
	if b, err := base64.StdEncoding.DecodeString(c.ClientID); err == nil && len(b) == 3 {
		w.Reserved = []int{int(b[0]), int(b[1]), int(b[2])}
	}
	return w, nil
}

type IPInfo struct {
	IP      string
	Country string
}

func PublicIP(ctx context.Context) (IPInfo, error) {
	var err error
	for _, p := range ipAPIs {
		var m map[string]any
		if err = get(ctx, p.url, &m); err == nil {
			ip, _ := m[p.ip].(string)
			addr, perr := netip.ParseAddr(ip)
			if perr == nil && addr.Is4() {
				country, _ := m[p.country].(string)
				return IPInfo{addr.String(), cmp.Or(country, "Unknown")}, nil
			}
			err = fmt.Errorf("%s gave %q, not an IPv4 address", p.url, ip)
		}
		logx.Debug("IP provider failed", "provider", p.url, "error", err)
	}
	return IPInfo{}, fmt.Errorf("no IP provider answered, last: %w", err)
}

// AnswerSize sends config.FirstRequest(host) to addr three times. The link has
// to skip an exact number of bytes, so the sizes must match. Cookies vary in
// size, so an answer that sets one is an error too.
func AnswerSize(ctx context.Context, addr, host string) (int, error) {
	size := 0
	for i := range 3 {
		n, err := answerSize(ctx, addr, host)
		if err != nil {
			return 0, err
		}
		if i > 0 && n != size {
			return 0, fmt.Errorf("the answer has %d or %d bytes", size, n)
		}
		size = n
	}
	return size, nil
}

func answerSize(ctx context.Context, addr, host string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := new(net.Dialer).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, config.FirstRequest(host)); err != nil {
		return 0, err
	}
	var raw bytes.Buffer
	resp, err := http.ReadResponse(bufio.NewReader(io.TeeReader(c, &raw)), nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return 0, err
	}
	if resp.StatusCode/100 != 3 || resp.Close || resp.Header.Get("Set-Cookie") != "" {
		return 0, fmt.Errorf("HTTP %s, need a redirect without cookies that keeps the connection open", resp.Status)
	}
	return raw.Len(), nil
}

func get(ctx context.Context, url string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	return call(req, out)
}

// Any status but 200 is an error with the start of the body.
func call(req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %s: %.200s", req.Method, req.URL, resp.Status, bytes.TrimSpace(b))
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s %s: %w", req.Method, req.URL, err)
	}
	return nil
}
