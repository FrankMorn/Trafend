//go:build !windows

package service

import "errors"

func DataDir() string                  { return "" }
func State() (installed, running bool) { return false, false }
func StartAsUser() error               { return errors.ErrUnsupported }
func Outdated() bool                   { return false }
func Run()                             {}
func RunElevated(...string) error      { return errors.ErrUnsupported }
func ElevatedTask(_, _ bool, _ string) {}
