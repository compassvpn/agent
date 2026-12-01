//go:build !linux

package setup

import "errors"

var errLinux = errors.New("setup runs on Linux only")

func makeSwap(path string, mb int) error { return errLinux }
func swapOn(path string) error           { return errLinux }
