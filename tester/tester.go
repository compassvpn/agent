// Package tester checks every client link through a short-lived xray process
// started from this same binary.
package tester

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/compassvpn/agent/logx"
)

// Result is one link's test: Delay in milliseconds, or -1 when it failed.
type Result struct {
	Link  string
	Name  string
	Delay int
}

// Labels are the vpn_config labels that don't come from the link itself.
type Labels struct {
	MachineID string
	IP        string
	Country   string
}

// traceURL is the page each link test fetches.
const traceURL = "https://cloudflare.com/cdn-cgi/trace"

// lastStartErr keeps a test xray that keeps failing to start from logging
// the same error every round.
var lastStartErr string

// Parse turns one of our links into an xray outbound (JSON form) tagged tag.
func Parse(link, tag string) (map[string]any, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "vless" {
		return nil, fmt.Errorf("not a vless link: %q", u.Scheme)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return nil, fmt.Errorf("bad port: %w", err)
	}
	q := u.Query()
	raw := func(k string) (json.RawMessage, error) {
		if v := q.Get(k); json.Valid([]byte(v)) {
			return json.RawMessage(v), nil
		}
		return nil, fmt.Errorf("%s is not valid JSON", k)
	}

	user := map[string]any{"id": u.User.Username(), "encryption": param(q, "encryption", "none")}
	if f := q.Get("flow"); f != "" {
		user["flow"] = f
	}
	network, security := param(q, "type", "tcp"), param(q, "security", "none")
	ss := map[string]any{"network": network, "security": security}
	switch network {
	case "tcp":
		ss["tcpSettings"] = map[string]any{"header": map[string]any{"type": param(q, "headerType", "none")}}
	case "httpupgrade":
		ss["httpupgradeSettings"] = map[string]any{"host": q.Get("host"), "path": q.Get("path")}
	case "xhttp":
		x := map[string]any{"host": q.Get("host"), "path": q.Get("path"), "mode": param(q, "mode", "auto")}
		if q.Has("extra") {
			if x["extra"], err = raw("extra"); err != nil {
				return nil, err
			}
		}
		ss["xhttpSettings"] = x
	case "kcp":
		k := map[string]any{}
		for _, p := range []string{"mtu", "tti", "uplinkCapacity", "downlinkCapacity", "cwndMultiplier"} {
			if n, err := strconv.Atoi(q.Get(p)); err == nil {
				k[p] = n
			}
		}
		ss["kcpSettings"] = k
	default:
		return nil, fmt.Errorf("unsupported type %q", network)
	}
	switch security {
	case "tls":
		t := map[string]any{"serverName": q.Get("sni"), "fingerprint": q.Get("fp")}
		if a := q.Get("alpn"); a != "" {
			t["alpn"] = strings.Split(a, ",")
		}
		ss["tlsSettings"] = t
	case "reality":
		ss["realitySettings"] = map[string]any{"serverName": q.Get("sni"), "fingerprint": q.Get("fp"),
			"publicKey": q.Get("pbk"), "shortId": q.Get("sid"), "spiderX": q.Get("spx")}
	case "none":
	default:
		return nil, fmt.Errorf("unsupported security %q", security)
	}
	if q.Has("fm") {
		if ss["finalmask"], err = raw("fm"); err != nil {
			return nil, err
		}
	}
	return map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{"vnext": []any{map[string]any{
			"address": u.Hostname(), "port": port, "users": []any{user}}}},
		"streamSettings": ss,
	}, nil
}

// param returns the query value of k, or def when it's missing or empty.
func param(q url.Values, k, def string) string {
	if v := q.Get(k); v != "" {
		return v
	}
	return def
}

// Run tests every link through a temporary `self xray run -c` process: one GET
// to https://cloudflare.com/cdn-cgi/trace per link, 10 s timeout, one retry,
// six at a time. workDir holds the temporary config. In debug mode it logs
// every link's result and prints the test xray's output.
func Run(ctx context.Context, self string, links []string, workDir string) []Result {
	logx.Debug("Testing configs", "count", len(links))
	results := make([]Result, len(links))
	for i, link := range links {
		_, name, _ := strings.Cut(link, "#")
		results[i] = Result{Link: link, Name: name, Delay: -1}
	}
	ports, err := freePorts(len(links))
	if err != nil {
		logx.Error("Couldn't test the links", "error", err)
		return results
	}
	cfg, errs := testConfig(links, ports)
	var todo []int
	for i, err := range errs {
		if err != nil {
			logx.Debug("Couldn't parse a link", "name", results[i].Name, "error", err)
		} else {
			todo = append(todo, i)
		}
	}
	if len(todo) == 0 {
		return results
	}
	path := filepath.Join(workDir, "test.json")
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		logx.Error("Couldn't write the test config", "error", err)
		return results
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, self, "xray", "run", "-c", path)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		logx.Error("Couldn't start the test xray", "error", err)
		return results
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	if err := ready(ports, todo, exited); err != nil {
		stop()
		<-exited
		output := strings.TrimSpace(out.String())
		output = output[strings.LastIndexByte(output, '\n')+1:] // xray's own error comes last
		if key := err.Error() + output; key != lastStartErr {
			lastStartErr = key
			logx.Error("Test xray failed", "error", err, "output", output)
		}
		return results
	}
	lastStartErr = ""

	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, i := range todo {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i].Delay = test(ctx, ports[i], results[i].Name)
		})
	}
	wg.Wait()
	stop()
	<-exited
	if logx.IsDebug() {
		for l := range strings.Lines(out.String()) {
			fmt.Print("tool=xray-test ", l)
		}
	}
	return results
}

// testConfig is the test xray's config: link i gets a socks inbound on
// 127.0.0.1:ports[i] routed to its own outbound. A link that doesn't parse is
// left out and gets its error in errs.
func testConfig(links []string, ports []int) (cfg map[string]any, errs []error) {
	var in, out, rules []any
	errs = make([]error, len(links))
	for i, link := range links {
		id := strconv.Itoa(i)
		ob, err := Parse(link, "out"+id)
		if err != nil {
			errs[i] = err
			continue
		}
		in = append(in, map[string]any{"tag": "in" + id, "listen": "127.0.0.1", "port": ports[i], "protocol": "socks"})
		out = append(out, ob)
		rules = append(rules, map[string]any{"inboundTag": []string{"in" + id}, "outboundTag": "out" + id})
	}
	log := map[string]any{"loglevel": "warning", "access": "none"}
	if logx.IsDebug() {
		log = map[string]any{"loglevel": "debug"} // access lines too
	}
	return map[string]any{
		"log":       log,
		"inbounds":  in,
		"outbounds": out,
		"routing":   map[string]any{"rules": rules},
	}, errs
}

// freePorts finds n unused loopback ports. It holds them all open until it
// returns, so they differ.
func freePorts(n int) ([]int, error) {
	ports := make([]int, n)
	for i := range ports {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		defer l.Close()
		ports[i] = l.Addr().(*net.TCPAddr).Port
	}
	return ports, nil
}

// ready waits up to 10 s for the socks ports of the links in todo to accept.
func ready(ports, todo []int, exited <-chan struct{}) error {
	deadline := time.Now().Add(10 * time.Second)
	for _, i := range todo {
		for {
			c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[i])))
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				return errors.New("its socks ports didn't open in 10 s")
			}
			select {
			case <-exited:
				return errors.New("it exited")
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return nil
}

// test fetches traceURL through a socks port, with one retry. It returns the
// delay in ms, or -1.
func test(ctx context.Context, port int, name string) int {
	proxy := &url.URL{Scheme: "socks5", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	client := &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	var err error
	for range 2 {
		var ms int
		if ms, err = get(ctx, client); err == nil {
			logx.Debug("Link passed", "name", name, "delay", time.Duration(ms)*time.Millisecond)
			return ms
		}
	}
	logx.Debug("Link failed", "name", name, "error", err)
	return -1
}

// get times one GET from sending the request to the end of the body, on a
// fresh connection. Only a 2xx counts.
func get(ctx context.Context, client *http.Client) (int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", traceURL, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)); err != nil {
		return 0, err
	}
	if resp.StatusCode/100 != 2 {
		return 0, fmt.Errorf("HTTP %s", resp.Status)
	}
	return int(time.Since(start).Milliseconds()), nil
}

var labelEscape = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// Exposition renders the results as vpn_config gauges with the labels the dashboard reads.
func Exposition(results []Result, l Labels) string {
	var lines []string
	for _, r := range results {
		u, err := url.Parse(r.Link)
		port := 0
		if err == nil {
			port, err = strconv.Atoi(u.Port())
		}
		if err != nil {
			logx.Error("Couldn't build the metric for a config", "link", r.Link, "error", err)
			continue
		}
		q := u.Query()
		_, name, _ := strings.Cut(r.Link, "#")
		var labels []string
		for _, kv := range [][2]string{
			{"config_link", r.Link}, {"config_name", name}, {"machine_id", l.MachineID}, {"ip", l.IP},
			{"country", l.Country}, {"config_protocol", u.Scheme}, {"config_host", strings.ToLower(u.Hostname())},
			{"config_port", strconv.Itoa(port)}, {"config_cipher", "none"},
			{"config_security", param(q, "security", "none")}, {"config_type", param(q, "type", "tcp")},
		} {
			labels = append(labels, kv[0]+`="`+labelEscape.Replace(kv[1])+`"`)
		}
		lines = append(lines, fmt.Sprintf("vpn_config{%s} %d", strings.Join(labels, ","), r.Delay))
	}
	return "# HELP vpn_config vpn config up(working) or down(not working).\n# TYPE vpn_config gauge\n" +
		strings.Join(lines, "\n") + "\n"
}
