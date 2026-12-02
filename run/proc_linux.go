package run

import "syscall"

// sysProcAttr makes the kernel kill a child when the agent dies, even by
// SIGKILL.
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
