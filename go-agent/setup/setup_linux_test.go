package setup

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// These read the real /proc and only open loopback sockets and temp files,
// so they're safe to run as root in WSL.

func TestCheckPortsNamesOwner(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	tcpPort, udpPort := l.Addr().(*net.TCPAddr).Port, u.LocalAddr().(*net.UDPAddr).Port

	err = checkPorts([]int{tcpPort}, []int{udpPort})
	me := "(pid " + strconv.Itoa(os.Getpid()) + ")"
	if err == nil || strings.Count(err.Error(), me) != 2 {
		t.Fatalf("checkPorts = %v, want both ports held by %s", err, me)
	}
	t.Log(err)

	l.Close()
	u.Close()
	if err := checkPorts([]int{tcpPort}, []int{udpPort}); err != nil {
		t.Errorf("after close: %v", err)
	}
}

func TestSocketOwners(t *testing.T) {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	inodes := holders(readSockets("tcp", "tcp6"), port, true)
	if len(inodes) != 1 {
		t.Fatalf("holders of %d = %v", port, inodes)
	}
	owners := socketOwners()[inodes[0]]
	if len(owners) != 1 || owners[0].pid != os.Getpid() || owners[0].name == "" {
		t.Errorf("owners = %+v, want this process", owners)
	}
	t.Logf("ssh ports here: %v", sshPorts())
}

func TestMakeSwap(t *testing.T) {
	p := filepath.Join(t.TempDir(), "swapfile")
	if err := makeSwap(p, 16); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Size() != 16<<20 || fi.Mode().Perm() != 0o600 {
		t.Errorf("size %d mode %v", fi.Size(), fi.Mode())
	}
	blkid, err := exec.LookPath("blkid")
	if err != nil {
		t.Skip("no blkid")
	}
	out, err := exec.Command(blkid, "-p", "-o", "value", "-s", "TYPE", p).CombinedOutput()
	if strings.TrimSpace(string(out)) != "swap" {
		t.Errorf("blkid says %q (%v), want swap", out, err)
	}
}
