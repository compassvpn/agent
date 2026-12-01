package setup

import (
	"encoding/binary"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ctnetlinkRequest asks ctnetlink for its stats. When it isn't loaded,
// nfnetlink has the kernel load nf_conntrack_netlink, which pulls in
// nf_conntrack, so no modprobe is needed.
func ctnetlinkRequest() error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 10})
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	msg := make([]byte, 20) // nlmsghdr + nfgenmsg
	binary.NativeEndian.PutUint32(msg[0:], 20)
	binary.NativeEndian.PutUint16(msg[4:], 1<<8|5) // NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET_STATS
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:], 1)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n >= 20 && binary.NativeEndian.Uint16(buf[4:]) == unix.NLMSG_ERROR {
		if e := int32(binary.NativeEndian.Uint32(buf[16:])); e != 0 {
			return unix.Errno(-e)
		}
	}
	return nil
}

// makeSwap writes a swap file the way mkswap does, without mkswap.
func makeSwap(path string, mb int) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	size := int64(mb) << 20
	if err := unix.Fallocate(int(f.Fd()), 0, 0, size); err != nil {
		// Zeros for filesystems without fallocate, like agent.yml's dd.
		zeros := make([]byte, 1<<20)
		for range mb {
			if _, err := f.Write(zeros); err != nil {
				return err
			}
		}
	}
	if _, err := f.WriteAt(swapHeader(size, os.Getpagesize()), 0); err != nil {
		return err
	}
	return f.Sync()
}

func swapOn(path string) error {
	p, err := unix.BytePtrFromString(path)
	if err != nil {
		return err
	}
	if _, _, e := unix.Syscall(unix.SYS_SWAPON, uintptr(unsafe.Pointer(p)), 0, 0); e != 0 {
		return e
	}
	return nil
}
