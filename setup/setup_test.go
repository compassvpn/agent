package setup

import (
	"strconv"
	"strings"
	"testing"
)

// What ufw 0.36.2 prints on Debian 13 with SSH and one other port allowed.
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
