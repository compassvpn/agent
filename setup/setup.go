// Package setup prepares the host as root before every start, so each step is
// idempotent and logs only changes. A bad OS, a taken port or a missing geo
// file stop the start. Anything else only warns. The firewall is left alone
// apart from the torrent filter's own table.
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

// The public ports. UDP 53 is added with vless-xdns-direct.
var (
	TCPPorts = []int{443, 2053, 2083, 2087, 8000, 8080, 8443, 8880}
	UDPPorts = []int{8443}
)

const (
	sysctlConf   = "/etc/sysctl.d/99-compassvpn.conf"
	journaldConf = "/etc/systemd/journald.conf.d/compassvpn.conf"
	swapFile     = "/swapfile"
	swapMB       = 1024
)

var sysctls = [][2]string{
	{"fs.file-max", "67108864"},
	{"net.core.default_qdisc", "fq"},
	{"net.ipv4.tcp_congestion_control", "bbr"},
	{"net.ipv4.tcp_max_syn_backlog", "10240"},
	{"net.ipv4.tcp_fin_timeout", "25"},
	{"net.core.netdev_max_backlog", "32768"},
	{"net.core.somaxconn", "8192"},
	{"net.core.optmem_max", "262144"},
	{"net.ipv4.tcp_rmem", "4096 262144 33554432"},
	{"net.ipv4.tcp_wmem", "4096 262144 33554432"},
	{"net.ipv4.tcp_mtu_probing", "1"},
	{"net.ipv4.tcp_slow_start_after_idle", "0"},
	{"net.ipv4.ip_local_port_range", "1024 65535"},
	{"net.ipv4.tcp_tw_reuse", "1"},
	// The wide range above covers our listen ports.
	{"net.ipv4.ip_local_reserved_ports", "2053,2083,2087,8000,8080,8443,8880,25000,29100,29550,54321"},
}

// The day's public trackers, since geosite.dat lags behind.
const trackerList = "https://raw.githubusercontent.com/XIU2/TrackersListCollection/master/all.txt"

func Run(e env.Env) error {
	if err := CheckOS(); err != nil {
		return err
	}
	// The unit's ReadWritePaths must exist.
	for _, dir := range []string{env.DataDir, env.LogDir, env.RunDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	// run has no DAC override, so root must own the env file.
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
		applySysctls("/proc/sys", sysctlConf)
		addSwap(swapFile, "/etc/fstab")
	}
	capJournal(journaldConf)
	TorrentFilter(e.On("ANTI_ABUSE"))
	// Up to v0.0.3 geoip.dat and geosite.dat were Loyalsoldier's, which lack
	// codes the rules use.
	if os.Remove(filepath.Join(env.AssetDir, "geosite_IR.dat")) == nil {
		for _, f := range []string{"geoip_IR.dat", "geoip.dat", "geosite.dat"} {
			os.Remove(filepath.Join(env.AssetDir, f))
		}
		logx.Info("Removed the old geo files")
	}
	if err := fetchGeo(env.AssetDir, config.GeoFiles, 7*24*time.Hour); err != nil {
		return err
	}
	if e.On("ANTI_ABUSE") {
		fetchTrackers()
	}
	return nil
}

func CheckOS() error {
	r, _ := env.Load("/etc/os-release")
	major, _ := strconv.Atoi(strings.Split(r["VERSION_ID"], ".")[0])
	if r["ID"] == "debian" && major >= 12 || r["ID"] == "ubuntu" && major >= 22 {
		return nil
	}
	return fmt.Errorf("unsupported OS %q, the agent needs Debian 12+ or Ubuntu 22.04+", r["PRETTY_NAME"])
}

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

// hostsLine replaces the last 127.0.1.1 line or appends one, but keeps one
// that lists the name, like cloud-init's "127.0.1.1 fqdn name".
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

func applySysctls(procSys, conf string) {
	if _, err := writeFile(conf, sysctlText()); err != nil {
		logx.Warn("Couldn't write the sysctl file", "path", conf, "error", err)
	}
	changed := 0
	for _, kv := range sysctls {
		p := filepath.Join(procSys, strings.ReplaceAll(kv[0], ".", "/"))
		// tcp_rmem and friends print with tabs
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

// Swap keeps xray from OOM kills on small servers. LXC can't swapon, so a
// failure only warns.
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

// mkswap's first page: version 1, last page, random UUID, SWAPSPACE2.
func swapHeader(size int64, pageSize int) []byte {
	h := make([]byte, pageSize)
	binary.NativeEndian.PutUint32(h[1024:], 1)
	binary.NativeEndian.PutUint32(h[1028:], uint32(size/int64(pageSize)-1))
	rand.Read(h[1036:1052])
	copy(h[pageSize-10:], "SWAPSPACE2")
	return h
}

// Only a new cap restarts journald.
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

// A failed download keeps the old file. Only a still missing one is an error,
// since xray can't start without it.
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

// Daily. A failed download keeps the old list or goes without.
func fetchTrackers() {
	if fi, err := os.Stat(env.Trackers); err == nil && time.Since(fi.ModTime()) < 24*time.Hour {
		return
	}
	if err := download(trackerList, env.Trackers); err != nil {
		logx.Warn("Couldn't download the tracker list", "error", err)
	}
}

// A fixed temp name, so a killed run leaves no half file or stray temps.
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

// writeFile reports whether it wrote.
func writeFile(path, text string) (bool, error) {
	if b, err := os.ReadFile(path); err == nil && string(b) == text {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	return true, os.WriteFile(path, []byte(text), 0o644)
}

// run puts cmd's output in the error.
func run(cmd *exec.Cmd) error {
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(cmd.Args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
