package setup

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/compassvpn/agent/env"
)

func TestCheckOS(t *testing.T) {
	for text, ok := range map[string]bool{
		"ID=debian\nVERSION_ID=\"13\"\n":                          true,
		"ID=debian\nVERSION_ID=\"11\"\n":                          true,
		"ID=debian\nVERSION_ID=\"10\"\nPRETTY_NAME=\"Debian 10\"": false,
		"ID=ubuntu\nVERSION_ID=\"22.04\"\n":                       true,
		"ID=ubuntu\nVERSION_ID=\"24.10\"\n":                       true,
		"ID=ubuntu\nVERSION_ID=\"20.04\"\n":                       false,
		"ID=debian\n":                                             false, // testing and sid have no VERSION_ID
		"ID=centos\nVERSION_ID=\"9\"\n":                           false,
		"":                                                        false,
	} {
		if err := checkOS(text); (err == nil) != ok {
			t.Errorf("checkOS(%q) = %v, want ok=%v", text, err, ok)
		}
	}
}

func TestHostsLine(t *testing.T) {
	cloudInit := "# managed by cloud-init\n127.0.1.1 node1 node1\n127.0.0.1 localhost\n"
	for _, c := range []struct{ in, want string }{
		{cloudInit, cloudInit},
		{"127.0.1.1 box.example.com box\n", "127.0.1.1 box.example.com box\n"},
		{"127.0.0.1 localhost\n127.0.1.1 old\n::1 localhost\n", "127.0.0.1 localhost\n127.0.1.1 box\n::1 localhost\n"},
		{"127.0.1.1 a\n127.0.1.1 b\n", "127.0.1.1 a\n127.0.1.1 box\n"},
		{"127.0.0.1 localhost", "127.0.0.1 localhost\n127.0.1.1 box\n"},
		{"#127.0.1.1 box\n", "#127.0.1.1 box\n127.0.1.1 box\n"},
		{"", "127.0.1.1 box\n"},
	} {
		name := "box"
		if c.in == cloudInit {
			name = "node1"
		}
		if got := hostsLine(c.in, name); got != c.want {
			t.Errorf("hostsLine(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestWithLine(t *testing.T) {
	line := "/swapfile none swap sw 0 0"
	fstab := "UUID=abc / ext4 defaults 0 1\n"
	if got := withLine(fstab, line); got != fstab+line+"\n" {
		t.Errorf("append: %q", got)
	}
	if got := withLine(fstab+line+"\n", line); got != fstab+line+"\n" {
		t.Errorf("second run changed fstab: %q", got)
	}
}

func TestSysctlText(t *testing.T) {
	text := sysctlText()
	for _, kv := range sysctls {
		if n := strings.Count(text, "\n"+kv[0]+" = "); n != 1 {
			t.Errorf("%s appears %d times", kv[0], n)
		}
	}
	// docker-compose.yml's container keys reach the host now.
	for _, k := range []string{"net.core.somaxconn = 8192", "net.ipv4.tcp_rmem = 4096 262144 33554432", "net.ipv4.ip_local_port_range = 1024 65535", "net.ipv4.tcp_tw_reuse = 1"} {
		if !strings.Contains(text, "\n"+k+"\n") {
			t.Errorf("missing %q", k)
		}
	}
	// Every listen port in the ephemeral range is reserved.
	var reserved string
	for _, kv := range sysctls {
		if kv[0] == "net.ipv4.ip_local_reserved_ports" {
			reserved = "," + kv[1] + ","
		}
	}
	for _, p := range append([]int{env.XrayAPIPort, env.XrayExporterPort, env.NodeExporterPort, env.MetricsPort}, append(TCPPorts, UDPPorts...)...) {
		if p >= 1024 && !strings.Contains(reserved, ","+strconv.Itoa(p)+",") {
			t.Errorf("port %d isn't reserved", p)
		}
	}
}

func TestApplySysctls(t *testing.T) {
	dir := t.TempDir()
	key := func(k string) string { return filepath.Join(dir, strings.ReplaceAll(k, ".", "/")) }
	for _, kv := range sysctls {
		os.MkdirAll(filepath.Dir(key(kv[0])), 0o755)
	}
	// Same value, printed with tabs like the kernel does: no write.
	rmem := key("net.ipv4.tcp_rmem")
	os.WriteFile(rmem, []byte("4096\t262144\t33554432\n"), 0o644)
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	os.Chtimes(rmem, old, old)
	os.WriteFile(key("fs.file-max"), []byte("9223372036854775807\n"), 0o644)

	conf := filepath.Join(dir, "sysctl.d", "99-compassvpn.conf")
	applySysctls(dir, conf)

	if fi, _ := os.Stat(rmem); !fi.ModTime().Equal(old) {
		t.Error("rewrote tcp_rmem although it had the value")
	}
	if b, _ := os.ReadFile(key("fs.file-max")); string(b) != "67108864" {
		t.Errorf("fs.file-max = %q", b)
	}
	if b, _ := os.ReadFile(conf); string(b) != sysctlText() {
		t.Errorf("sysctl file = %q", b)
	}
}

func TestSwapHeader(t *testing.T) {
	h := swapHeader(64<<20, 4096)
	if len(h) != 4096 || string(h[4086:]) != "SWAPSPACE2" {
		t.Fatalf("bad magic %q", h[4086:])
	}
	if v, last := binary.NativeEndian.Uint32(h[1024:]), binary.NativeEndian.Uint32(h[1028:]); v != 1 || last != 16383 {
		t.Errorf("version %d last_page %d", v, last)
	}
	if bytes.Equal(h[1036:1052], make([]byte, 16)) {
		t.Error("no UUID")
	}
}

// /proc/net tables from a Debian 13 host, with documentation addresses and
// Caddy on 8880.
const (
	procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5188 1 00000000cd1561e1 100 0 0 10 0
   1: 0A7100CB:0016 146433C6:F0BB 01 00000000:00000000 02:000AFC71 00000000     0        0 125039 4 00000000001e2498 20 4 13 10 -1
`
	procTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:22B0 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 38355 2 000000007f2a795b 100 0 0 10 0
`
	procUDP = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  729: 0A7100CB:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3692 2 00000000835fb18a 0
`
)

func TestParseProcNet(t *testing.T) {
	tcp := parseProcNet(procTCP + procTCP6)
	ip := netip.MustParseAddr
	want := []socket{{ip("0.0.0.0"), 22, true, "5188"}, {ip("203.0.113.10"), 22, false, "125039"}, {ip("::"), 8880, true, "38355"}}
	if !reflect.DeepEqual(tcp, want) {
		t.Fatalf("tcp = %+v", tcp)
	}
	if got := holders(tcp, 22, true); !reflect.DeepEqual(got, []string{"5188"}) {
		t.Errorf("22/tcp holders = %v, want only the listener", got)
	}
	if got := holders(tcp, 8880, true); !reflect.DeepEqual(got, []string{"38355"}) {
		t.Errorf("8880/tcp holders = %v", got)
	}
	if got := holders(tcp, 443, true); got != nil {
		t.Errorf("443/tcp holders = %v", got)
	}
	if got := holders(parseProcNet(procUDP), 68, false); !reflect.DeepEqual(got, []string{"3692"}) {
		t.Errorf("68/udp holders = %v", got)
	}

	// UDP 53: resolver stubs on loopback don't count, the wildcard and the
	// host's own address do.
	row := func(addr, inode string) string {
		return "  1: " + addr + ":0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   991        0 " + inode + " 2 0000000000000000 0\n"
	}
	udp := parseProcNet(row("3500007F", "1") + row("3600007F", "2") + row("00000000000000000000000001000000", "3") +
		row("00000000", "4") + row("0A7100CB", "5"))
	if got := holders(udp, 53, false); !reflect.DeepEqual(got, []string{"4", "5"}) {
		t.Errorf("53/udp holders = %v, want the wildcard and the host address", got)
	}
}

func TestConfigPorts(t *testing.T) {
	text := "Include /etc/ssh/sshd_config.d/*.conf\n#Port 22\n  Port 2222\nport=2200\nPorts 1\nPort 2222\nPort\n"
	if got := configPorts(text); !reflect.DeepEqual(got, []int{2222, 2200}) {
		t.Errorf("configPorts = %v", got)
	}
	if got := configPorts("# nothing set\n"); got != nil {
		t.Errorf("configPorts = %v", got)
	}
}

// What ufw 0.36.2 on Debian 13 printed in round 1 (step4a.log).
const ufwActive = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
29080/tcp                  ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
29080/tcp (v6)             ALLOW IN    Anywhere (v6)
`

func TestUfwCommands(t *testing.T) {
	join := func(cmds [][]string) string {
		var s []string
		for _, c := range cmds {
			s = append(s, strings.Join(c, " "))
		}
		return strings.Join(s, ", ")
	}
	allPorts := "allow 443/tcp, allow 2053/tcp, allow 2083/tcp, allow 2087/tcp, allow 8000/tcp, allow 8080/tcp, allow 8443/tcp, allow 8880/tcp, allow 8443/udp"

	ssh, cmds := ufwCommands("Status: inactive\n", []int{22}, UDPPorts)
	if join(ssh) != "allow 22/tcp" || join(cmds) != "default deny incoming, default allow outgoing, "+allPorts+", --force enable" {
		t.Errorf("inactive: %q then %q", join(ssh), join(cmds))
	}
	// A failed `ufw status` looks the same as an inactive firewall.
	if ssh, cmds := ufwCommands("", []int{22}, UDPPorts); len(ssh) != 1 || len(cmds) != 12 {
		t.Errorf("no status: %q then %q", join(ssh), join(cmds))
	}

	ssh, cmds = ufwCommands(ufwActive, []int{22}, UDPPorts)
	if len(ssh) != 0 || join(cmds) != allPorts {
		t.Errorf("active: %q then %q", join(ssh), join(cmds))
	}
	ssh, _ = ufwCommands(ufwActive, []int{22, 2222}, UDPPorts)
	if join(ssh) != "allow 2222/tcp" {
		t.Errorf("second SSH port: %q", join(ssh))
	}

	full := ufwActive
	for _, p := range TCPPorts {
		full += strconv.Itoa(p) + "/tcp                     ALLOW IN    Anywhere\n"
	}
	full += "8443/udp                     ALLOW IN    Anywhere\n"
	if ssh, cmds := ufwCommands(full, []int{22}, UDPPorts); len(ssh)+len(cmds) != 0 {
		t.Errorf("complete: %q then %q", join(ssh), join(cmds))
	}
	if _, cmds := ufwCommands(full, []int{22}, []int{8443, 53}); join(cmds) != "allow 53/udp" {
		t.Errorf("XDNS: %q", join(cmds))
	}
	reject := strings.Replace(full, "deny (incoming)", "reject (incoming)", 1)
	if _, cmds := ufwCommands(reject, []int{22}, UDPPorts); join(cmds) != "default deny incoming" {
		t.Errorf("reject policy: %q", join(cmds))
	}
}

func TestAllowed(t *testing.T) {
	for row, want := range map[string]bool{
		"22/tcp                     ALLOW IN    Anywhere":          true,
		"22                         ALLOW IN    Anywhere":          true,
		"22/tcp                     LIMIT IN    Anywhere":          true,
		"22/tcp                     ALLOW IN    Anywhere  # ssh":   true,
		"22/tcp (v6)                ALLOW IN    Anywhere (v6)":     false,
		"22/tcp                     ALLOW IN    203.0.113.7":       false,
		"22/tcp                     DENY IN     Anywhere":          false,
		"22/tcp on eth0             ALLOW IN    Anywhere":          false,
		"22/udp                     ALLOW IN    Anywhere":          false,
		"2222/tcp                   ALLOW IN    Anywhere":          false,
		"Anywhere                   ALLOW IN    22/tcp":            false,
		"OpenSSH                    ALLOW IN    Anywhere":          false,
		"22/tcp                     ALLOW OUT   Anywhere":          false,
		"22/tcp                     ALLOW IN    Anywhere on eth0":  false,
		"22/tcp                     ALLOW IN    Anywhere (log)":    false,
		"22/tcp                     ALLOW IN    Anywhere  # a b c": true,
	} {
		if got := allowed("Status: active\n"+row+"\n", 22, "tcp"); got != want {
			t.Errorf("allowed(%q) = %v", row, got)
		}
	}
}

func TestFetchGeo(t *testing.T) {
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		if r.URL.Path == "/fail" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("new " + r.URL.Path))
	}))
	defer srv.Close()

	dir := t.TempDir()
	write := func(name, text string, age time.Duration) {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(text), 0o644)
		os.Chtimes(p, time.Now().Add(-age), time.Now().Add(-age))
	}
	write("fresh.dat", "fresh", time.Hour)
	write("stale.dat", "stale", 8*24*time.Hour)
	write("kept.dat", "kept", 8*24*time.Hour)
	files := [][2]string{
		{"fresh.dat", srv.URL + "/fresh"},
		{"stale.dat", srv.URL + "/stale"},
		{"kept.dat", srv.URL + "/fail"},
		{"missing.dat", srv.URL + "/missing"},
	}
	if err := fetchGeo(dir, files, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"fresh.dat": "fresh", "stale.dat": "new /stale", "kept.dat": "kept", "missing.dat": "new /missing"} {
		if b, _ := os.ReadFile(filepath.Join(dir, name)); string(b) != want {
			t.Errorf("%s = %q, want %q", name, b, want)
		}
	}
	if hits["/fresh"] != 0 {
		t.Error("downloaded a fresh file")
	}

	// A file that's still missing after a failed download is an error.
	err := fetchGeo(dir, [][2]string{{"gone.dat", srv.URL + "/fail"}}, 7*24*time.Hour)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("missing file with a failed download: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) > 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func TestWriteFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journald.conf.d", "compassvpn.conf")
	for i, want := range []bool{true, false} {
		changed, err := writeFile(p, "[Journal]\nSystemMaxUse=1G\n")
		if err != nil || changed != want {
			t.Errorf("write %d: changed=%v err=%v", i, changed, err)
		}
	}
}
