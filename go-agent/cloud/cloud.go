// Package cloud talks to the outside services: Cloudflare DNS, WARP
// registration and the public IP lookup.
package cloud

import (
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

// The services, vars so the tests can point them at a local server.
var (
	cfAPI   = "https://api.cloudflare.com/client/v4"
	warpAPI = "https://api.cloudflareclient.com/v0a1922/reg"
	ipAPIs  = []struct{ url, ip, country string }{
		{"https://ipinfo.io/json", "ip", "country"},
		{"https://reallyfreegeoip.org/json/", "ip", "country_name"},
		{"https://api.ipify.org?format=json", "ip", "country"},
	}
	warpDelay = 2 * time.Second // between two registrations
)

// client makes every call over IPv4 and never through a proxy. The agent's
// records and links are IPv4, and an IP lookup over IPv6 would return the
// wrong address on a dual-stack host.
var client = func() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp4", addr)
	}
	return &http.Client{Transport: t, Timeout: 30 * time.Second}
}()

// Record is one A record the agent owns. Name is the full name, as
// config.Names returns it.
type Record struct {
	Name    string
	IP      string
	Proxied bool
}

// ZoneName returns the zone's domain name.
func ZoneName(ctx context.Context, token, zoneID string) (string, error) {
	var zone struct{ Name string }
	err := cf(ctx, token, "GET", "/zones/"+zoneID, nil, &zone)
	return zone.Name, err
}

// EnsureRecords creates each record, or updates it when its IP or proxy flag
// differs. It never touches other records.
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

// EnsureNS hands a one-letter name under zone to host with an NS record and
// returns it: the one that already points to host, or else the first from c
// on with no record at or under it. It never changes other records.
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

// dnsRecord is the part of a Cloudflare DNS record the agent reads.
type dnsRecord struct {
	ID      string
	Name    string
	Type    string
	Content string
	Proxied bool
}

// cf calls the Cloudflare v4 API and decodes the answer's result into out.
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

// Warps returns n WARP accounts. It reuses the ones saved in path and
// registers and saves the rest.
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
		// Saved after each one, so a failure halfway keeps what's done.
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

// register signs up one WARP account, like shared_lib/xray.py's register_warp.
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
	// The client id is WireGuard's reserved bytes, base64. xray takes exactly 3.
	if b, err := base64.StdEncoding.DecodeString(c.ClientID); err == nil && len(b) == 3 {
		w.Reserved = []int{int(b[0]), int(b[1]), int(b[2])}
	}
	return w, nil
}

type IPInfo struct {
	IP      string
	Country string
}

// PublicIP looks up this server's public IPv4 address and its country. It asks
// each provider in turn, like shared_lib/network.py's get_public_ip.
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

// get fetches url with a 5 s timeout and decodes the JSON answer into out.
func get(ctx context.Context, url string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	return call(req, out)
}

// call sends req and decodes the JSON answer into out. Any status but 200 is
// an error that carries the start of the body.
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
