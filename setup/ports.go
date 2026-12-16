package setup

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

// One line of /proc/net/{tcp,tcp6,udp,udp6}.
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

// hex in 32-bit little-endian words
func procIP(h string) netip.Addr {
	b, _ := hex.DecodeString(h)
	for i := 0; i+4 <= len(b); i += 4 {
		slices.Reverse(b[i : i+4])
	}
	a, _ := netip.AddrFromSlice(b)
	return a.Unmap()
}

func readSockets(names ...string) []socket {
	var out []socket
	for _, n := range names {
		b, _ := os.ReadFile("/proc/net/" + n)
		out = append(out, parseProcNet(string(b))...)
	}
	return out
}

// TCP listeners or any bound UDP socket. Loopback UDP 53 (resolved's stub)
// doesn't count, since xray binds 53 on the host's own IPv4.
func holders(socks []socket, port int, tcp bool) []string {
	var inodes []string
	for _, s := range socks {
		if s.port == port && (s.listen || !tcp) && !(port == 53 && !tcp && s.ip.IsLoopback()) {
			inodes = append(inodes, s.inode)
		}
	}
	return inodes
}

// All holders per inode: a socket-activated sshd shares with pid 1.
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

// checkPorts names the holders, an older agent included.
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
