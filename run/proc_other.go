//go:build !linux

package run

import "syscall"

// The agent runs on Linux only. This lets the package build elsewhere.
func sysProcAttr() *syscall.SysProcAttr { return nil }
