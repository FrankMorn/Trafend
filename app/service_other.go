//go:build !windows

package main

import "errors"

func serviceDataDir() string                  { return "" }
func serviceState() (installed, running bool) { return false, false }
func startServiceAsUser() error               { return errors.ErrUnsupported }
func serviceOutdated() bool                   { return false }
func runService()                             {}
func runElevated(...string) error             { return errors.ErrUnsupported }
func elevatedTask(_, _ bool, _ string)        {}
