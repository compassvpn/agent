// Package run is the agent's main process: it builds the configs, starts the
// linked tools as child processes, and runs the link tests and metrics push.
package run

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/compassvpn/agent/cloud"
	"github.com/compassvpn/agent/config"
	"github.com/compassvpn/agent/env"
	"github.com/compassvpn/agent/front"
	"github.com/compassvpn/agent/logx"
	"github.com/compassvpn/agent/metrics"
	"github.com/compassvpn/agent/setup"
	"github.com/compassvpn/agent/tester"
)

const (
	caddyFile = env.RunDir + "/caddy.json"
	xrayFile  = env.RunDir + "/xray.json"
	linksFile = env.DataDir + "/config-links.txt"
)

// restartDelay is how long a tool that exited waits before it starts again.
const restartDelay = 5 * time.Second

func Main(e env.Env, version string) (err error) {
	sig, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	defer func() {
		if sig.Err() != nil {
			err = nil // stopped while starting up, which isn't a failure
		}
	}()
	// Returning, on SIGTERM or an error, stops every child and loop and waits
	// for them.
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(sig)
	defer cancel()

	self, err := os.Executable()
	if err != nil {
		return err
	}
	logx.Info("Agent starting", "version", version)
	for _, k := range []string{"IDENTIFIER", "CF_API_TOKEN", "CF_ZONE_ID"} {
		if e[k] == "" {
			return fmt.Errorf("%s must be set in %s", k, env.File)
		}
	}
	token, zoneID := e["CF_API_TOKEN"], e["CF_ZONE_ID"]
	ip, err := publicIP(ctx, e["SERVER_IP"])
	if err != nil {
		return err
	}
	zone, err := cloud.ZoneName(ctx, token, zoneID)
	if err != nil {
		return err
	}
	sub, direct := config.Names(e, ip.IP, zone)
	recs := []cloud.Record{{Name: direct, IP: ip.IP}, {Name: sub, IP: ip.IP, Proxied: true}}
	if err := cloud.EnsureRecords(ctx, token, zoneID, recs); err != nil {
		return err
	}
	kv := []any{"cdn", sub, "direct", direct}
	// vless-xdns-direct needs an NS record that hands a one-letter name, c or
	// the next free letter, to the direct name, and UDP 53 on the host's own
	// IPv4. Without them config leaves it out.
	var xdns, hostIP string
	if config.Enabled(e, "vless-xdns-direct") {
		h, err := localIP()
		if err == nil {
			xdns, err = cloud.EnsureNS(ctx, token, zoneID, zone, direct)
		}
		if err != nil {
			logx.Warn("Couldn't set up XDNS", "error", err)
		} else {
			hostIP = h
			kv = append(kv, "xdns", xdns)
		}
	}
	logx.Info("DNS records ready", kv...)
	// xray's xicmp listens on raw ICMP sockets for IPv4 and IPv6. They need
	// CAP_NET_RAW, which the unit has only if start saw vless-xicmp-direct
	// on, and a kernel with IPv6.
	var rawICMP bool
	if config.Enabled(e, "vless-xicmp-direct") {
		if err := openRawICMP(); err != nil {
			logx.Warn("Couldn't open raw ICMP sockets", "error", err)
		} else {
			rawICMP = true
		}
	}

	// warpNeed is how many WARP accounts the last build wanted and couldn't
	// get, so it fell back to the direct outbound. 0 when it didn't.
	var warpNeed int
	build := func(crt, key string) (*config.Result, error) {
		warpNeed = 0
		return config.Build(config.Input{Env: e, ServerIP: ip.IP, Domain: zone, CertFile: crt, KeyFile: key,
			XDNSName: xdns, HostIP: hostIP, RawICMP: rawICMP,
			Warps: func(n int) ([]config.Warp, error) {
				ws, err := cloud.Warps(ctx, env.WarpFile, n)
				if err != nil {
					warpNeed = n
				}
				return ws, err
			}})
	}
	crt, key, haveCert := certFiles(env.CaddyDir, direct)
	res, err := build(crt, key)
	if err != nil {
		return err
	}
	caddy, err := front.Build(front.Input{Routes: res.Routes, Direct: direct, Fake: e.Get("FAKE_WEBSITE", "www.divar.ir"), CFToken: token, Debug: logx.IsDebug()})
	if err != nil {
		return err
	}
	if err := os.WriteFile(caddyFile, caddy, 0600); err != nil {
		return err
	}
	start := func(name string, args ...string) (stop func()) {
		return supervise(ctx, &wg, os.Stdout, name, append([]string{self}, args...)...)
	}
	start("caddy", "caddy", "run", "--config", caddyFile)

	// On a fresh box the build above left the TLS inbound out and only fed
	// Caddy its routes. xray reads the cert while it parses its config, so it
	// waits for Caddy's first one and gets a build with that inbound back in.
	if !haveCert {
		if crt, key, err = waitCert(ctx, direct); err != nil {
			return err
		}
		if res, err = build(crt, key); err != nil {
			return err
		}
	}
	logx.Info("TLS cert ready", "cert", crt)
	if err := writeXray(ctx, self, res.Xray); err != nil {
		return err
	}
	stopXray := start("xray", "xray", "run", "-c", xrayFile)
	logx.Info("Xray started")
	level := "info"
	if logx.IsDebug() {
		level = "debug"
	}
	exporter := []string{"xray-exporter", "--listen", fmt.Sprint("127.0.0.1:", env.XrayExporterPort),
		"--xray-endpoint", fmt.Sprint("127.0.0.1:", env.XrayAPIPort), "--user-traffic-metrics",
		"--log-path", env.XrayAccessLog, "--geoip-dir", env.GeoIPDir, "--log-level", level}
	if key := e["DBIP_KEY"]; key != "" {
		// db-ip's full database instead of GeoLite2, updated daily.
		exporter = append(exporter, "--dbip-key", key)
	}
	start("xray-exporter", exporter...)
	start("node-exporter", "node-exporter", "--collector.disable-defaults", "--collector.uname", "--collector.cpu",
		"--collector.meminfo", "--collector.filesystem", "--collector.netdev", "--collector.time", "--collector.stat",
		"--collector.pressure", "--web.listen-address", fmt.Sprint("127.0.0.1:", env.NodeExporterPort), "--log.level", "warn")

	// The latest vpn_config text, pushed with the metrics and served on
	// loopback for `compassvpn-agent configs`. It's a 503 until the first test.
	var vpn atomic.Value
	ln, err := net.Listen("tcp", fmt.Sprint("127.0.0.1:", env.MetricsPort))
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { ln.Close() })
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		text, _ := vpn.Load().(string)
		if text == "" {
			http.Error(w, "not tested yet", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		io.WriteString(w, text)
	})
	go http.Serve(ln, mux)
	if err := os.WriteFile(linksFile, []byte(strings.Join(res.Links, "\n")+"\n"), 0644); err != nil {
		return err
	}

	tested := make(chan struct{}) // closed after the first test run
	var links []string
	for _, l := range res.Links {
		if strings.HasPrefix(l, "vless://") {
			links = append(links, l)
		}
	}
	if len(links) == 0 {
		logx.Warn("No vless links to test")
		close(tested)
	} else {
		labels := tester.Labels{MachineID: machineID(), IP: ip.IP, Country: ip.Country}
		wg.Go(func() { testLoop(ctx, self, links, labels, &vpn, tested) })
	}
	wg.Go(func() { pushLoop(ctx, metrics.FromEnv(e, ip.IP), &vpn, tested, e.On("ANTI_ABUSE")) })

	var redeploy <-chan time.Time
	if at, ok := redeployAt(e["REDEPLOY_INTERVAL"], time.Now()); ok {
		redeploy = time.After(time.Until(at))
		logx.Info("Restart scheduled", "at", at.Format(time.RFC3339))
	}

	// The only goroutine that restarts xray from here on. Hourly: rotate
	// xray's logs (Caddy rolls its own). A renewal needs nothing, since xray re-reads the cert files
	// every hour on its own. Every 5 minutes while WARP accounts are missing
	// (signups are rate limited): register the rest, then move xray onto WARP.
	// When REDEPLOY_INTERVAL is due: stop the agent, and systemd starts it again.
	wg.Go(func() {
		reload := func(c, k string) error {
			res, err := build(c, k)
			if err == nil {
				err = writeXray(ctx, self, res.Xray)
			}
			if err != nil {
				return err
			}
			crt, key = c, k
			stopXray()
			stopXray = start("xray", "xray", "run", "-c", xrayFile)
			return nil
		}
		hourly, retry := time.NewTicker(time.Hour), time.NewTicker(5*time.Minute)
		defer hourly.Stop()
		defer retry.Stop()
		var seen last
		for {
			select {
			case <-ctx.Done():
				return
			case <-redeploy:
				logx.Info("Restarting for REDEPLOY_INTERVAL")
				cancel()
				return
			case <-hourly.C:
				for _, f := range []string{env.XrayAccessLog, env.XrayErrorLog} {
					if err := rotate(f, 100<<20, 2, time.Now()); err != nil {
						logx.Warn("Couldn't rotate a log", "file", f, "error", err)
					}
				}
			case <-retry.C:
				n := warpNeed
				if n == 0 {
					continue
				}
				_, err := cloud.Warps(ctx, env.WarpFile, n)
				if err == nil {
					err = reload(crt, key)
				}
				switch {
				case ctx.Err() != nil:
					return
				case err != nil:
					warpNeed = n // a failed reload counts too
					if seen.changed(err.Error()) {
						logx.Warn("WARP still not ready, retrying every 5 minutes", "error", err)
					}
				case warpNeed == 0:
					logx.Info("Xray restarted on WARP")
				}
			}
		}
	})
	<-ctx.Done()
	return nil
}

var intervalRe = regexp.MustCompile(`^([0-9]+)([dm])$`)

// redeployAt returns when REDEPLOY_INTERVAL restarts an agent that started at
// start: 04:00 UTC on the date N days (Nd) or N months (Nm) after its start
// date, so an agent restarted at 04:00 keeps the same schedule. It returns
// false for an empty or invalid interval, 0d and 0m included.
func redeployAt(interval string, start time.Time) (time.Time, bool) {
	m := intervalRe.FindStringSubmatch(interval)
	if m == nil {
		return time.Time{}, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n == 0 {
		return time.Time{}, false
	}
	t := start.UTC().AddDate(0, 0, n)
	if m[2] == "m" {
		t = start.UTC().AddDate(0, n, 0)
	}
	return time.Date(t.Year(), t.Month(), t.Day(), 4, 0, 0, 0, time.UTC), true
}

// publicIP looks up the public IP and country, up to 5 tries 10 s apart.
// SERVER_IP, when set, wins over the address found, and then a failed lookup
// only costs the country.
func publicIP(ctx context.Context, serverIP string) (cloud.IPInfo, error) {
	var info cloud.IPInfo
	var err error
	for try := 1; ; try++ {
		if info, err = cloud.PublicIP(ctx); err == nil || try == 5 {
			break
		}
		logx.Warn("Public IP lookup failed, retrying", "attempt", fmt.Sprintf("%d/5", try), "error", err)
		if !sleep(ctx, 10*time.Second) {
			return info, ctx.Err()
		}
	}
	if serverIP != "" {
		return cloud.IPInfo{IP: serverIP, Country: cmp.Or(info.Country, "Unknown")}, nil
	}
	if err != nil {
		return info, fmt.Errorf("couldn't find the public IP: %w", err)
	}
	logx.Debug("Public IP found", "ip", info.IP, "country", info.Country)
	return info, nil
}

// localIP returns the IPv4 address the host sends from: the public one, or
// the private one behind NAT.
func localIP() (string, error) {
	c, err := net.Dial("udp4", "1.1.1.1:53") // sets the route, sends nothing
	if err != nil {
		return "", err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String(), nil
}

// openRawICMP opens and closes the raw ICMP sockets xray's xicmp listens on.
func openRawICMP() error {
	for _, a := range [][2]string{{"ip4:icmp", "0.0.0.0"}, {"ip6:ipv6-icmp", "::"}} {
		c, err := net.ListenPacket(a[0], a[1])
		if err != nil {
			return err
		}
		c.Close()
	}
	return nil
}

// waitCert waits up to 10 minutes for Caddy to store the domain's cert.
func waitCert(ctx context.Context, domain string) (string, string, error) {
	logx.Info("Waiting for the TLS cert", "domain", domain)
	for range 300 {
		if !sleep(ctx, 2*time.Second) {
			return "", "", ctx.Err()
		}
		if crt, key, ok := certFiles(env.CaddyDir, domain); ok {
			return crt, key, nil
		}
	}
	return "", "", fmt.Errorf("no TLS cert for %s after 10 minutes, see %s", domain, env.CaddyErrorLog)
}

// certFiles returns where Caddy stores the domain's cert and key, and whether
// an unexpired cert is there. An expired cert doesn't count, since config
// leaves the TLS inbound out for it and Caddy renews it in place.
func certFiles(storage, domain string) (crt, key string, ok bool) {
	crt, key = front.CertFiles(storage, domain)
	// Caddy writes the key first, so the cert means both are there.
	b, _ := os.ReadFile(crt)
	if p, _ := pem.Decode(b); p != nil {
		if cert, err := x509.ParseCertificate(p.Bytes); err == nil && time.Now().Before(cert.NotAfter) {
			return crt, key, true
		}
	}
	return crt, key, false
}

// writeXray writes the xray config and checks it with `xray run -test`. Only a
// config that passes replaces the one in place.
func writeXray(ctx context.Context, self string, cfg map[string]any) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := xrayFile + ".new"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, self, "xray", "run", "-test", "-c", tmp).CombinedOutput()
	if err != nil || logx.IsDebug() {
		w := &lines{prefix: "tool=xray ", w: os.Stdout}
		w.Write(out)
		w.flush()
	}
	if err != nil {
		return fmt.Errorf("the xray config failed its test: %w", err)
	}
	return os.Rename(tmp, xrayFile)
}

// supervise runs cmd as the child process name, and starts it again
// restartDelay after it exits, until ctx ends or stop is called. stop waits
// for the child to exit. Each line of the child's output goes to out with
// tool=<name> in front.
func supervise(ctx context.Context, wg *sync.WaitGroup, out io.Writer, name string, cmd ...string) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	wg.Go(func() {
		defer close(done)
		// Pdeathsig fires when the thread that started the child exits, so
		// this goroutine keeps its own thread.
		runtime.LockOSThread()
		for {
			w := &lines{prefix: "tool=" + name + " ", w: out}
			c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
			c.Stdout, c.Stderr = w, w
			c.SysProcAttr = sysProcAttr()
			c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) }
			c.WaitDelay = 10 * time.Second
			err := c.Run()
			w.flush()
			// Waiting first keeps a stop, which systemd sends to the children
			// too, from looking like a crash.
			if !sleep(ctx, restartDelay) {
				return
			}
			logx.Warn("Tool stopped, restarting it", "tool", name, "error", err)
		}
	})
	return func() { cancel(); <-done }
}

// lines writes a child's output to w one line at a time, each with prefix in
// front, so the journal can tell the tools apart.
type lines struct {
	prefix string
	w      io.Writer
	buf    []byte
}

func (l *lines) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		l.w.Write(append([]byte(l.prefix), l.buf[:i+1]...))
		l.buf = l.buf[i+1:]
	}
}

// flush ends a last line that has no newline.
func (l *lines) flush() {
	if len(l.buf) > 0 {
		l.Write([]byte("\n"))
	}
}

// testLoop tests the links 15 s after xray starts, then every 5 minutes, or
// every 15 s while every link fails. It closes tested after the first run.
func testLoop(ctx context.Context, self string, links []string, l tester.Labels, vpn *atomic.Value, tested chan struct{}) {
	firstDone := sync.OnceFunc(func() { close(tested) })
	var seen last
	for wait := 15 * time.Second; sleep(ctx, wait); {
		results := tester.Run(ctx, self, links, env.RunDir)
		if ctx.Err() != nil {
			return
		}
		log, msg, kv := outcome(results)
		if seen.changed(fmt.Sprint(msg, kv)) {
			log(msg, kv...)
		}
		if len(results) > 0 {
			vpn.Store(tester.Exposition(results, l))
		}
		wait = 5 * time.Minute
		if !slices.ContainsFunc(results, func(r tester.Result) bool { return r.Delay >= 0 }) {
			wait = 15 * time.Second
		}
		firstDone()
	}
}

// outcome sums up a test run for the log.
func outcome(results []tester.Result) (log func(string, ...any), msg string, kv []any) {
	var failed []string
	for _, r := range results {
		if r.Delay < 0 {
			failed = append(failed, r.Name)
		}
	}
	passed := fmt.Sprintf("%d/%d", len(results)-len(failed), len(results))
	switch {
	case len(results) == 0:
		return logx.Error, "Link tests gave no results", nil
	case len(failed) == len(results):
		return logx.Warn, "All configs failing", []any{"passed", passed, "failed", strings.Join(failed, ",")}
	case len(failed) > 0:
		return logx.Warn, "Some configs failing", []any{"passed", passed, "failed", strings.Join(failed, ",")}
	}
	return logx.Info, "All configs passing", []any{"passed", passed}
}

// pushLoop pushes the metrics every 5 minutes, starting after the first test
// run, with the torrent filter's drop counters when torrent is true. It logs
// the first success, each new error and the recovery.
func pushLoop(ctx context.Context, c metrics.Config, vpn *atomic.Value, tested chan struct{}, torrent bool) {
	if c.URL == "" {
		logx.Warn("REMOTE_WRITE_URL is empty, not pushing metrics")
		return
	}
	select {
	case <-tested:
	case <-ctx.Done():
		return
	}
	var seen last
	for {
		text, _ := vpn.Load().(string)
		if torrent {
			text += setup.TorrentDrops()
		}
		n, err := metrics.Push(ctx, c, text)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil && seen.changed(err.Error()):
			logx.Warn("Couldn't push metrics", "error", err)
		case err == nil && seen.changed("pushed"):
			logx.Info("Metrics pushed", "samples", n)
		}
		if !sleep(ctx, 5*time.Minute) {
			return
		}
	}
}

// last remembers the outcome a loop logged last, so a loop that repeats
// every few minutes speaks up only when its outcome changes.
type last string

func (l *last) changed(key string) bool {
	if string(*l) == key {
		return false
	}
	*l = last(key)
	return true
}

// rotate gzips path into path-YYYYMMDD-<unix>.gz and empties it once it's
// over limit bytes, like the logrotate copytruncate rule it replaces, and
// keeps the newest keep copies.
func rotate(path string, limit int64, keep int, now time.Time) error {
	if fi, err := os.Stat(path); err != nil || fi.Size() <= limit {
		return nil
	}
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s-%s-%d.gz", path, now.Format("20060102"), now.Unix())
	dst, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		src.Close()
		return err
	}
	zw := gzip.NewWriter(dst)
	_, err = io.Copy(zw, src)
	if err = errors.Join(err, zw.Close(), dst.Close(), src.Close()); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Truncate(path, 0); err != nil {
		return err
	}
	old, _ := filepath.Glob(path + "-*.gz")
	slices.Sort(old)
	for _, f := range old[:max(len(old)-keep, 0)] {
		os.Remove(f)
	}
	return nil
}

// sleep waits d, or less when ctx ends. It reports whether ctx is still on.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func machineID() string {
	b, _ := os.ReadFile("/etc/machine-id")
	return strings.TrimSpace(string(b))
}
