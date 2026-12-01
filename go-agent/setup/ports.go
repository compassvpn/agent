package setup

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/compassvpn/agent/logx"
)

const ufw = "/usr/sbin/ufw"

// socket is one line of /proc/net/{tcp,tcp6,udp,udp6}.
type socket struct {
	ip     netip.Addr
	port   int
	listen bool // TCP state 0A
	inode  string
}

type proc struct {
	pid  int
	name string
}

// parseProcNet reads the sockets in a /proc/net/tcp-style table.
func parseProcNet(text string) []socket {
	var out []socket
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[0] == "sl" {
			continue
		}
		addr, hexPort, _ := strings.Cut(f[1], ":")
		port, err := strconv.ParseUint(hexPort, 16, 16)
		if err != nil {
			continue
		}
		out = append(out, socket{procIP(addr), int(port), f[3] == "0A", f[9]})
	}
	return out
}

// procIP decodes a /proc/net address: hex in 32-bit little-endian words.
func procIP(h string) netip.Addr {
	b, _ := hex.DecodeString(h)
	for i := 0; i+4 <= len(b); i += 4 {
		slices.Reverse(b[i : i+4])
	}
	a, _ := netip.AddrFromSlice(b)
	return a.Unmap()
}

// readSockets reads the named tables in /proc/net, such as tcp and tcp6.
func readSockets(names ...string) []socket {
	var out []socket
	for _, n := range names {
		b, _ := os.ReadFile("/proc/net/" + n)
		out = append(out, parseProcNet(string(b))...)
	}
	return out
}

// holders returns the inodes of the sockets that hold port: TCP listeners, or
// any UDP socket bound to it. UDP 53 on loopback, like systemd-resolved's
// stub, doesn't count, since xray binds 53 on the host's own IPv4 only.
func holders(socks []socket, port int, tcp bool) []string {
	var inodes []string
	for _, s := range socks {
		if s.port == port && (s.listen || !tcp) && !(port == 53 && !tcp && s.ip.IsLoopback()) {
			inodes = append(inodes, s.inode)
		}
	}
	return inodes
}

// socketOwners maps each socket inode to every process that holds it. A
// socket-activated sshd shares its listener with pid 1, for example.
func socketOwners() map[string][]proc {
	owners := map[string][]proc{}
	dirs, _ := os.ReadDir("/proc")
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		fds, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		name := ""
		for _, fd := range fds {
			link, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name()))
			inode, ok := strings.CutPrefix(link, "socket:[")
			if !ok {
				continue
			}
			if name == "" {
				b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
				name = strings.TrimSpace(string(b))
			}
			inode = strings.TrimSuffix(inode, "]")
			if !slices.Contains(owners[inode], proc{pid, name}) {
				owners[inode] = append(owners[inode], proc{pid, name})
			}
		}
	}
	return owners
}

// checkPorts fails when something already holds one of the ports, and names
// the processes. That includes an older agent run from the same binary path.
func checkPorts(tcpPorts, udpPorts []int) error {
	tcp, udp := readSockets("tcp", "tcp6"), readSockets("udp", "udp6")
	var owners map[string][]proc
	var taken []string
	check := func(port int, proto string, socks []socket) {
		inodes := holders(socks, port, proto == "tcp")
		if len(inodes) == 0 {
			return
		}
		if owners == nil {
			owners = socketOwners()
		}
		var who []string
		for _, inode := range inodes {
			for _, p := range owners[inode] {
				if w := fmt.Sprintf("%s (pid %d)", p.name, p.pid); !slices.Contains(who, w) {
					who = append(who, w)
				}
			}
		}
		msg := fmt.Sprintf("%d/%s", port, proto)
		if len(who) > 0 {
			msg += " by " + strings.Join(who, ", ")
		}
		taken = append(taken, msg)
	}
	for _, p := range tcpPorts {
		check(p, "tcp", tcp)
	}
	for _, p := range udpPorts {
		check(p, "udp", udp)
	}
	if len(taken) > 0 {
		return fmt.Errorf("ports in use: %s", strings.Join(taken, "; "))
	}
	return nil
}

// sshPorts returns the ports sshd listens on, else the ones sshd_config and
// its drop-ins set, else 22, like agent.yml. It keeps every port it finds.
func sshPorts() []int {
	var ports []int
	owners := socketOwners()
	for _, s := range readSockets("tcp", "tcp6") {
		isSSHD := slices.ContainsFunc(owners[s.inode], func(p proc) bool { return p.name == "sshd" })
		if s.listen && isSSHD && !slices.Contains(ports, s.port) {
			ports = append(ports, s.port)
		}
	}
	if len(ports) > 0 {
		return ports
	}
	files, _ := filepath.Glob("/etc/ssh/sshd_config.d/*.conf")
	for _, f := range append([]string{"/etc/ssh/sshd_config"}, files...) {
		b, _ := os.ReadFile(f)
		ports = append(ports, configPorts(string(b))...)
	}
	if len(ports) > 0 {
		return ports
	}
	return []int{22}
}

// configPorts returns the Port values in an sshd_config file.
func configPorts(text string) []int {
	var ports []int
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.ReplaceAll(line, "=", " "))
		if len(f) < 2 || !strings.EqualFold(f[0], "Port") {
			continue
		}
		if p, err := strconv.Atoi(f[1]); err == nil && !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	return ports
}

// firewall is agent.yml's UFW part, without its /etc/default/ufw edit: allow
// SSH, deny incoming, allow outgoing, allow the agent's ports, enable.
func firewall(udp []int) error {
	if _, err := os.Stat(ufw); err != nil {
		if err := aptInstall("ufw"); err != nil {
			logx.Warn("Couldn't install ufw, skipping the firewall", "error", err)
			return nil
		}
		logx.Info("Installed ufw")
	}
	cmd := exec.Command(ufw, "status", "verbose")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	status, _ := cmd.Output()
	sshCmds, cmds := ufwCommands(string(status), sshPorts(), udp)
	var ran []string
	for _, args := range sshCmds {
		// Never go on to enable the firewall without SSH.
		if err := run(exec.Command(ufw, args...)); err != nil {
			return err
		}
		ran = append(ran, strings.Join(args, " "))
	}
	for _, args := range cmds {
		if err := run(exec.Command(ufw, args...)); err != nil {
			logx.Warn("A ufw command failed", "error", err)
			continue
		}
		ran = append(ran, strings.Join(args, " "))
	}
	if len(ran) > 0 {
		logx.Info("Firewall updated", "ufw", strings.Join(ran, ", "))
	}
	return nil
}

// ufwCommands returns the ufw commands still needed, judged by `ufw status
// verbose`: the SSH allows first, then the rest. An inactive firewall shows
// no rules, so it gets every command; ufw skips the rules it has already.
func ufwCommands(status string, ssh, udp []int) (sshCmds, cmds [][]string) {
	active := strings.Contains(status, "Status: active")
	for _, p := range ssh {
		if !active || !allowed(status, p, "tcp") {
			sshCmds = append(sshCmds, []string{"allow", fmt.Sprintf("%d/tcp", p)})
		}
	}
	if !active || !strings.Contains(status, "deny (incoming)") {
		cmds = append(cmds, []string{"default", "deny", "incoming"})
	}
	if !active || !strings.Contains(status, "allow (outgoing)") {
		cmds = append(cmds, []string{"default", "allow", "outgoing"})
	}
	for _, rule := range []struct {
		ports []int
		proto string
	}{{TCPPorts, "tcp"}, {udp, "udp"}} {
		for _, p := range rule.ports {
			if !active || !allowed(status, p, rule.proto) {
				cmds = append(cmds, []string{"allow", fmt.Sprintf("%d/%s", p, rule.proto)})
			}
		}
	}
	if !active {
		cmds = append(cmds, []string{"--force", "enable"})
	}
	return sshCmds, cmds
}

// allowed reports whether an IPv4 row of `ufw status` lets port/proto in from
// anywhere. A port rule without a protocol covers both.
func allowed(status string, port int, proto string) bool {
	for _, line := range strings.Split(status, "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && (f[0] == fmt.Sprintf("%d/%s", port, proto) || f[0] == strconv.Itoa(port)) &&
			(f[1] == "ALLOW" || f[1] == "LIMIT") && f[2] == "IN" && f[3] == "Anywhere" && (len(f) == 4 || f[4] == "#") {
			return true
		}
	}
	return false
}

// aptInstall installs a package, and refreshes the package lists and tries
// again when the first try fails.
func aptInstall(pkg string) error {
	apt := func(args ...string) error {
		cmd := exec.Command("apt-get", append([]string{"-q", "-o", "DPkg::Lock::Timeout=60"}, args...)...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		return run(cmd)
	}
	if apt("install", "-y", pkg) == nil {
		return nil
	}
	apt("update")
	return apt("install", "-y", pkg)
}
