package cloud

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/compassvpn/agent/config"
)

func TestZoneName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good-token" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}`))
			return
		}
		if r.URL.Path != "/zones/z1" {
			t.Errorf("path %s", r.URL.Path)
		}
		w.Write([]byte(`{"success":true,"result":{"id":"z1","name":"example.com"}}`))
	}))
	defer srv.Close()
	cfAPI = srv.URL

	if name, err := ZoneName(context.Background(), "good-token", "z1"); err != nil || name != "example.com" {
		t.Fatalf("got %q, %v", name, err)
	}
	_, err := ZoneName(context.Background(), "bad-secret", "z1")
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "bad-secret") {
		t.Fatalf("want a 403 error without the token, got %v", err)
	}
}

// fakeCF is a zone in memory that answers the calls EnsureRecords and
// EnsureNS make and notes every other call.
type fakeCF struct {
	mu     sync.Mutex
	recs   []map[string]any
	writes []string
}

func (f *fakeCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const list = "/zones/z1/dns_records"
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	var result any = map[string]any{}
	switch q := r.URL.Query(); {
	case r.Method == "GET" && r.URL.Path == list:
		found := []map[string]any{}
		for _, rec := range f.recs {
			if !q.Has("name") || rec["type"] == q.Get("type") && rec["name"] == q.Get("name") {
				found = append(found, rec)
			}
		}
		result = found
	case r.Method == "POST" && r.URL.Path == list:
		body["id"] = fmt.Sprint("id", len(f.recs))
		f.recs = append(f.recs, body)
		f.writes = append(f.writes, "POST")
	case r.Method == "PATCH" && strings.HasPrefix(r.URL.Path, list+"/"):
		for _, rec := range f.recs {
			if rec["id"] == strings.TrimPrefix(r.URL.Path, list+"/") {
				maps.Copy(rec, body)
			}
		}
		f.writes = append(f.writes, "PATCH")
	default:
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}
	json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
}

func TestEnsureRecords(t *testing.T) {
	other := map[string]any{"id": "other", "type": "A", "name": "other.example.com", "content": "198.51.100.9", "proxied": false}
	f := &fakeCF{recs: []map[string]any{maps.Clone(other)}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfAPI = srv.URL
	recs := []Record{{"n-203011310-direct.example.com", "203.0.113.10", false}, {"n-203011310.example.com", "203.0.113.10", true}}
	ensure := func(want string) {
		t.Helper()
		f.writes = nil
		if err := EnsureRecords(context.Background(), "tok", "z1", recs); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(f.writes, ","); got != want {
			t.Fatalf("writes %q, want %q", got, want)
		}
		for i, r := range recs {
			rec := f.recs[i+1]
			if rec["name"] != r.Name || rec["type"] != "A" || rec["content"] != r.IP || rec["proxied"] != r.Proxied || rec["ttl"] != 1.0 {
				t.Fatalf("record %v, want %+v", rec, r)
			}
		}
	}

	ensure("POST,POST") // a fresh zone gets both
	ensure("")          // nothing to do when they match
	recs[0].IP, recs[1].IP = "203.0.113.11", "203.0.113.11"
	ensure("PATCH,PATCH") // a new IP updates them in place
	recs[1].Proxied = false
	ensure("PATCH")
	if len(f.recs) != 3 || !reflect.DeepEqual(f.recs[0], other) {
		t.Fatalf("other records changed: %v", f.recs)
	}
}

// EnsureNS skips letters with a record at or under them, and a node keeps its
// letter when an earlier one frees up.
func TestEnsureNS(t *testing.T) {
	f := &fakeCF{recs: []map[string]any{
		{"type": "A", "name": "c.example.com", "content": "198.51.100.9"},
		{"type": "NS", "name": "d.example.com", "content": "ns.elsewhere.net"},
		{"type": "TXT", "name": "x.e.example.com", "content": "hi"},
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfAPI = srv.URL
	ensure := func(host, want, writes string) {
		t.Helper()
		f.writes = nil
		got, err := EnsureNS(context.Background(), "tok", "z1", "example.com", host)
		if err != nil || got != want || strings.Join(f.writes, ",") != writes {
			t.Fatalf("got %q, %v, writes %q; want %q, writes %q", got, err, f.writes, want, writes)
		}
	}

	ensure("n-direct.example.com", "f.example.com", "POST")
	if rec := f.recs[3]; rec["type"] != "NS" || rec["content"] != "n-direct.example.com" || rec["ttl"] != 1.0 {
		t.Fatalf("record %v", rec)
	}
	ensure("N-direct.example.com", "f.example.com", "") // already there, in any case
	f.recs = f.recs[1:]
	ensure("n-direct.example.com", "f.example.com", "")
	ensure("m-direct.example.com", "c.example.com", "POST")

	f.recs = nil
	for l := 'c'; l <= 'z'; l++ {
		f.recs = append(f.recs, map[string]any{"type": "A", "name": string(l) + ".example.com"})
	}
	if _, err := EnsureNS(context.Background(), "tok", "z1", "example.com", "n-direct.example.com"); err == nil {
		t.Fatal("want an error when every letter is taken")
	}
}

func TestWarps(t *testing.T) {
	var mu sync.Mutex
	var keys []string // the public keys the fake API got
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("CF-Client-Version") != "a-6.3-1922" || r.Header.Get("User-Agent") != "okhttp/3.12.1" {
			t.Errorf("request %s %v", r.Method, r.Header)
		}
		var body struct{ Key, Type, Tos string }
		json.NewDecoder(r.Body).Decode(&body)
		if body.Type != "Android" || body.Tos == "" {
			t.Errorf("body %+v", body)
		}
		mu.Lock()
		defer mu.Unlock()
		keys = append(keys, body.Key)
		switch len(keys) {
		case 3: // a bare answer: no peers, and a client id that isn't 3 bytes
			w.Write([]byte(`{"config":{"client_id":"AQIDBA==","interface":{"addresses":{"v4":"172.16.0.4"}}}}`))
		case 4:
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte("{\"success\":false}\n"))
		default:
			fmt.Fprintf(w, `{"id":"x","config":{"client_id":"AQID","peers":[{"public_key":"peer=","endpoint":{"host":"engage.cloudflareclient.com:2408"}}],"interface":{"addresses":{"v4":"172.16.0.%d","v6":"2606:4700::%d"}}}}`, len(keys)+1, len(keys))
		}
	}))
	defer srv.Close()
	warpAPI, warpDelay = srv.URL, 0
	path := filepath.Join(t.TempDir(), "warp.json")
	ctx := context.Background()

	two, err := Warps(ctx, path, 2)
	if err != nil || len(two) != 2 || len(keys) != 2 {
		t.Fatalf("got %v, %v after %d registrations", two, err, len(keys))
	}
	for i, w := range two {
		b, _ := base64.StdEncoding.DecodeString(w.PrivateKey)
		priv, err := ecdh.X25519().NewPrivateKey(b)
		if err != nil || base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()) != keys[i] {
			t.Fatalf("account %d: the private key doesn't match the public key sent (%v)", i, err)
		}
	}
	want := config.Warp{Addresses: []string{"172.16.0.2", "2606:4700::1"}, PrivateKey: two[0].PrivateKey, PeerKey: "peer=", Reserved: []int{1, 2, 3}}
	if !reflect.DeepEqual(two[0], want) {
		t.Fatalf("got %+v, want %+v", two[0], want)
	}

	if one, err := Warps(ctx, path, 1); err != nil || len(keys) != 2 || !reflect.DeepEqual(one, two[:1]) {
		t.Fatalf("saved accounts not reused: %v, %v, %d registrations", one, err, len(keys))
	}

	three, err := Warps(ctx, path, 3)
	if err != nil || len(keys) != 3 || !reflect.DeepEqual(three[:2], two) {
		t.Fatalf("got %v, %v after %d registrations", three, err, len(keys))
	}
	if w := three[2]; w.PeerKey != "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" || w.Reserved != nil || !reflect.DeepEqual(w.Addresses, []string{"172.16.0.4"}) {
		t.Fatalf("bare answer gave %+v", w)
	}

	if _, err := Warps(ctx, path, 4); err == nil || !strings.HasSuffix(err.Error(), `429 Too Many Requests: {"success":false}`) {
		t.Fatalf("want the trimmed 429 error, got %q", err)
	}
	var saved []config.Warp
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &saved); err != nil || !reflect.DeepEqual(saved, three) {
		t.Fatalf("saved %s, %v", b, err)
	}
}

func TestPublicIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			w.WriteHeader(http.StatusBadGateway)
		case "/junk":
			w.Write([]byte(`{"ip":"<script>","country":"XX"}`))
		case "/v6":
			w.Write([]byte(`{"ip":"2001:db8::1","country":"DE"}`))
		case "/named":
			w.Write([]byte(`{"ip":"203.0.113.7","country_name":"Finland"}`))
		case "/bare":
			w.Write([]byte(`{"ip":"203.0.113.8"}`))
		}
	}))
	defer srv.Close()
	use := func(paths ...string) {
		ipAPIs = nil
		for _, p := range paths {
			country := "country"
			if p == "/named" {
				country = "country_name"
			}
			ipAPIs = append(ipAPIs, struct{ url, ip, country string }{srv.URL + p, "ip", country})
		}
	}
	ctx := context.Background()

	use("/down", "/junk", "/v6", "/named")
	if got, err := PublicIP(ctx); err != nil || got != (IPInfo{"203.0.113.7", "Finland"}) {
		t.Fatalf("got %+v, %v", got, err)
	}
	use("/bare")
	if got, err := PublicIP(ctx); err != nil || got != (IPInfo{"203.0.113.8", "Unknown"}) {
		t.Fatalf("got %+v, %v", got, err)
	}
	use("/down", "/v6")
	if got, err := PublicIP(ctx); err == nil {
		t.Fatalf("got %+v, want an error", got)
	}
}
