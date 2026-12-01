//go:build !linux

package setup

import "errors"

var errLinux = errors.New("setup runs on Linux only")

func ctnetlinkRequest() error            { return errLinux }
func makeSwap(path string, mb int) error { return errLinux }
func swapOn(path string) error           { return errLinux }
