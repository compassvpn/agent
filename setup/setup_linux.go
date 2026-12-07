package setup

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// makeSwap writes a swap file the way mkswap does, without mkswap.
func makeSwap(path string, mb int) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	size := int64(mb) << 20
	if err := unix.Fallocate(int(f.Fd()), 0, 0, size); err != nil {
		// Zeros for filesystems without fallocate.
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
