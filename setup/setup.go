// Package setup prepares the host. The unit runs it as
// full root before every start (ExecStartPre=+), so every step is idempotent,
// quick on repeat and logs only what it changes. An unsupported OS, a taken
// port, a failed SSH allow or a missing geo file stop the start, since the
// unit would only crash-loop on them. Everything else warns and moves on.
package setup

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compassvpn/agent/config"
	"github.com/compassvpn/agent/env"
	"github.com/compassvpn/agent/logx"
)

// The public ports the agent listens on, plus UDP 53 when vless-xdns-direct
// is on. UFW allows exactly these.
var (
	TCPPorts = []int{443, 2053, 2083, 2087, 8000, 8080, 8443, 8880}
	UDPPorts = []int{8443}
)

const (
	sysctlConf   = "/etc/sysctl.d/99-compassvpn.conf"
	journaldConf = "/etc/systemd/journald.conf.d/compassvpn.conf"
	swapFile     = "/swapfile"
	swapMB       = 2048
)

// sysctls are the kernel settings the node runs with.
var sysctls = [][2]string{
	{"fs.file-max", "67108864"},
	{"net.core.default_qdisc", "fq"},
	{"net.ipv4.tcp_congestion_control", "bbr"},
	{"net.ipv4.tcp_max_syn_backlog", "10240"},
	{"net.ipv4.tcp_fin_timeout", "25"},
	{"net.core.netdev_max_backlog", "32768"},
	{"net.netfilter.nf_conntrack_max", "1048576"},
	{"net.netfilter.nf_conntrack_buckets", "262144"},
	// Just over Go's default 2 h keepalive, so live flows keep refreshing.
	{"net.netfilter.nf_conntrack_tcp_timeout_established", "7440"},
	{"net.netfilter.nf_conntrack_tcp_timeout_time_wait", "30"},
	{"net.core.somaxconn", "8192"},
	{"net.core.optmem_max", "262144"},
	{"net.ipv4.tcp_rmem", "4096 262144 33554432"},
	{"net.ipv4.tcp_wmem", "4096 262144 33554432"},
	{"net.ipv4.tcp_mtu_probing", "1"},
	{"net.ipv4.tcp_slow_start_after_idle", "0"},
	{"net.ipv4.ip_local_port_range", "1024 65535"},
	{"net.ipv4.tcp_tw_reuse", "1"},
	// The wide port range above covers our listen ports, so keep outgoing
	// connections off them.
	{"net.ipv4.ip_local_reserved_ports", "2053,2083,2087,8000,8080,8443,8880,25000,29100,29550,54321"},
}

// xray's geo files and where they come from.
var geoFiles = [][2]string{
	{"geoip.dat", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"},
	{"geosite.dat", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"},
	{"geoip_IR.dat", "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat"},
	{"geosite_IR.dat", "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat"},
}

func Run(e env.Env) error {
	if err := CheckOS(); err != nil {
		return err
	}
	// The unit's ReadWritePaths must exist before the agent starts.
	for _, dir := range []string{env.DataDir, env.LogDir, env.RunDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	// run has no DAC override, so it can read the env file only if root owns it.
	if err := os.Chown(env.File, 0, 0); err != nil {
		return err
	}
	udp := UDPPorts
	if config.Enabled(e, "vless-xdns-direct") {
		udp = append(slices.Clip(udp), 53)
	}
	if err := checkPorts(TCPPorts, udp); err != nil {
		return err
	}
	addHostname("/etc/hosts")
	setUTC()
	if _, err := os.Stat("/proc/user_beancounters"); err == nil {
		logx.Info("OpenVZ detected, skipping the kernel tuning")
	} else {
		loadConntrack()
		applySysctls("/proc/sys", sysctlConf)
		addSwap(swapFile, "/etc/fstab")
	}
	capJournal(journaldConf)
	if err := firewall(udp); err != nil {
		return err
	}
	return fetchGeo(env.AssetDir, geoFiles, 7*24*time.Hour)
}

// CheckOS allows Debian 12+ and Ubuntu 22.04+.
func CheckOS() error {
	r, _ := env.Load("/etc/os-release")
	major, _ := strconv.Atoi(strings.Split(r["VERSION_ID"], ".")[0])
	if r["ID"] == "debian" && major >= 12 || r["ID"] == "ubuntu" && major >= 22 {
		return nil
	}
	return fmt.Errorf("unsupported OS %q, the agent needs Debian 12+ or Ubuntu 22.04+", r["PRETTY_NAME"])
}

// addHostname makes the hostname resolve with a 127.0.1.1 line.
func addHostname(path string) {
	name, err := os.Hostname()
	if err != nil {
		logx.Warn("Couldn't read the hostname", "error", err)
		return
	}
	name, _, _ = strings.Cut(name, ".")
	b, err := os.ReadFile(path)
	if err == nil {
		if text := hostsLine(string(b), name); text != string(b) {
			err = os.WriteFile(path, []byte(text), 0o644)
			if err == nil {
				logx.Info("Added the hostname to /etc/hosts", "line", "127.0.1.1 "+name)
			}
		}
	}
	if err != nil {
		logx.Warn("Couldn't add the hostname to /etc/hosts", "error", err)
	}
}

// hostsLine returns the hosts file with a "127.0.1.1 <name>" line. It
// replaces the last 127.0.1.1 line or appends one, but it keeps a line that
// already lists the name, such as cloud-init's "127.0.1.1 fqdn name".
func hostsLine(text, name string) string {
	lines := strings.Split(text, "\n")
	last := -1
	for i, l := range lines {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "127.0.1.1" {
			if slices.Contains(f[1:], name) {
				return text
			}
			last = i
		}
	}
	if last >= 0 {
		lines[last] = "127.0.1.1 " + name
		return strings.Join(lines, "\n")
	}
	return withLine(text, "127.0.1.1 "+name)
}

// withLine returns text with line appended, unless it has that line already.
func withLine(text, line string) string {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == line {
			return text
		}
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text + line + "\n"
}

// setUTC sets the timezone to UTC. A link to UTC or Etc/UTC
// counts as done.
func setUTC() {
	if t, _ := os.Readlink("/etc/localtime"); strings.HasSuffix(t, "zoneinfo/UTC") || strings.HasSuffix(t, "zoneinfo/Etc/UTC") {
		return
	}
	if err := run(exec.Command("timedatectl", "set-timezone", "Etc/UTC")); err != nil {
		logx.Warn("Couldn't set the timezone to UTC", "error", err)
		return
	}
	logx.Info("Timezone set to UTC")
}

// loadConntrack loads nf_conntrack, which a fresh Debian box doesn't, so its
// sysctls exist.
func loadConntrack() {
	const probe = "/proc/sys/net/netfilter/nf_conntrack_max"
	if _, err := os.Stat(probe); err == nil {
		return
	}
	err := ctnetlinkRequest()
	if _, serr := os.Stat(probe); err == nil && serr != nil {
		err = errors.New("the module didn't load")
	}
	if err != nil {
		logx.Warn("Couldn't load nf_conntrack", "error", err)
		return
	}
	logx.Info("Loaded nf_conntrack")
}

// applySysctls writes the sysctl file for boot and sets each key that differs
// in procSys now.
func applySysctls(procSys, conf string) {
	if _, err := writeFile(conf, sysctlText()); err != nil {
		logx.Warn("Couldn't write the sysctl file", "path", conf, "error", err)
	}
	changed := 0
	for _, kv := range sysctls {
		p := filepath.Join(procSys, strings.ReplaceAll(kv[0], ".", "/"))
		// The kernel prints tcp_rmem and friends with tabs.
		if b, err := os.ReadFile(p); err == nil && strings.Join(strings.Fields(string(b)), " ") == kv[1] {
			continue
		}
		if err := os.WriteFile(p, []byte(kv[1]), 0o644); err != nil {
			logx.Warn("Couldn't set a sysctl", "key", kv[0], "error", err)
			continue
		}
		logx.Debug("Set a sysctl", "key", kv[0], "value", kv[1])
		changed++
	}
	if changed > 0 {
		logx.Info("Sysctls applied", "changed", changed)
	}
}

func sysctlText() string {
	var b strings.Builder
	b.WriteString("# compassvpn-agent setup rewrites this file on every start.\n")
	for _, kv := range sysctls {
		fmt.Fprintf(&b, "%s = %s\n", kv[0], kv[1])
	}
	return b.String()
}

// addSwap adds a swap file when the box has none, so xray doesn't get
// OOM-killed on small servers. LXC and friends can't swapon, so a failure only
// warns.
func addSwap(path, fstab string) {
	if b, err := os.ReadFile("/proc/swaps"); err != nil || strings.Contains(strings.TrimSpace(string(b)), "\n") {
		return
	}
	err := swapOn(path) // a file left by an earlier run
	if err != nil {
		if err = makeSwap(path, swapMB); err == nil {
			err = swapOn(path)
		}
	}
	if err != nil {
		os.Remove(path)
		logx.Warn("Couldn't add swap", "error", err)
		return
	}
	b, err := os.ReadFile(fstab)
	if text := withLine(string(b), path+" none swap sw 0 0"); err == nil && text != string(b) {
		err = os.WriteFile(fstab, []byte(text), 0o644)
	}
	if err != nil {
		logx.Warn("Couldn't add the swap file to fstab", "error", err)
	}
	logx.Info("Swap added", "path", path, "size_mb", swapMB)
}

// swapHeader is the first page mkswap writes: version 1, the last page, a
// random UUID and the SWAPSPACE2 magic at the end.
func swapHeader(size int64, pageSize int) []byte {
	h := make([]byte, pageSize)
	binary.NativeEndian.PutUint32(h[1024:], 1)
	binary.NativeEndian.PutUint32(h[1028:], uint32(size/int64(pageSize)-1))
	rand.Read(h[1036:1052])
	copy(h[pageSize-10:], "SWAPSPACE2")
	return h
}

// capJournal caps the journal at 1 GB. Only a new cap restarts journald and
// trims the journal.
func capJournal(path string) {
	changed, err := writeFile(path, "[Journal]\nSystemMaxUse=1G\n")
	if err == nil && changed {
		err = run(exec.Command("systemctl", "restart", "systemd-journald"))
		if err == nil {
			err = run(exec.Command("journalctl", "--vacuum-size=1G"))
		}
		if err == nil {
			logx.Info("Journal capped", "max", "1G")
		}
	}
	if err != nil {
		logx.Warn("Couldn't cap the journal", "error", err)
	}
}

// fetchGeo downloads the geo files into dir when they're missing or older than
// maxAge. A failed download keeps the old file. Only a file that's still
// missing is an error, since xray can't start without it.
func fetchGeo(dir string, files [][2]string, maxAge time.Duration) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var got []string
	var errs []error
	for _, f := range files {
		path := filepath.Join(dir, f[0])
		fi, err := os.Stat(path)
		if err == nil && time.Since(fi.ModTime()) < maxAge {
			continue
		}
		if err := download(f[1], path); err != nil {
			if fi != nil {
				logx.Warn("Couldn't refresh a geo file, keeping the old one", "file", f[0], "error", err)
			} else {
				errs = append(errs, err)
			}
			continue
		}
		got = append(got, f[0])
	}
	if len(got) > 0 {
		logx.Info("Geo files updated", "files", strings.Join(got, ","))
	}
	return errors.Join(errs...)
}

// download saves url as path through a fixed temp name, so a run that gets
// killed leaves no half file under the real name and no stray temp files.
func download(url, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// writeFile writes text to path unless it's there already, and reports
// whether it wrote.
func writeFile(path, text string) (bool, error) {
	if b, err := os.ReadFile(path); err == nil && string(b) == text {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	return true, os.WriteFile(path, []byte(text), 0o644)
}

// run runs cmd and puts its output in the error when it fails.
func run(cmd *exec.Cmd) error {
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(cmd.Args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
