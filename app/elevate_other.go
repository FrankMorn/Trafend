//go:build !windows

package main

import "errors"

func isElevated() bool        { return false }
func relaunchElevated() error { return errors.New("only on Windows") }
func waitForExit(pid int)     {}

func relaunch() error { return errors.New("only on Windows") }
