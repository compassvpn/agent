//go:build !linux

package run

import "syscall"

// Lets the package build off Linux.
func sysProcAttr() *syscall.SysProcAttr { return nil }
