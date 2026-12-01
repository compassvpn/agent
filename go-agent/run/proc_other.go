//go:build !linux

package run

import "syscall"

// The agent runs on Linux only. This lets the tests build elsewhere.
func sysProcAttr() *syscall.SysProcAttr { return nil }
