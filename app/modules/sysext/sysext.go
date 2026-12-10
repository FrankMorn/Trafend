// Package sysext installs Trafend's system extension on macOS and turns its
// content filter and DNS proxy on and off. It is a MyGo native module: the
// implementation is the Swift package in swift/ (see AGENTS.md). Elsewhere
// NewManager returns errors.ErrUnsupported.
package sysext

import (
	"context"

	"github.com/egoist/mygo/native"
)

// Manager talks to SystemExtensions and NetworkExtension for the app. The
// requests must come from the app bundle that holds the extension, in
// /Applications, signed with the system-extension entitlements.
//
//mygo:native
type Manager interface {
	// Bundled returns the bundle ID of the system extension inside the
	// running app (Contents/Library/SystemExtensions), or "" when the app
	// has none, as under go run.
	Bundled() (string, error)
	// Activate asks macOS to install the extension, or to replace an older
	// version, and returns when it is active. onApproval is called when the
	// user must first allow it in System Settings; Activate keeps waiting.
	Activate(ctx context.Context, extensionID string, onApproval func()) error
	// Deactivate removes the extension.
	Deactivate(ctx context.Context, extensionID string) error
	// Configure saves the content filter and DNS proxy configurations of
	// the extension, on or off. Turning the filter on the first time makes
	// macOS ask the user to allow filtering network content.
	Configure(ctx context.Context, extensionID string, enable bool) error
	// Status reports the saved configurations.
	Status(ctx context.Context) (Status, error)
}

// Status is the state of the configurations.
type Status struct {
	Filter bool // the content filter is on
	DNS    bool // the DNS proxy is on
}

var (
	// ErrNotInApplications: macOS installs system extensions only from
	// apps in /Applications.
	ErrNotInApplications = native.NewError("not_in_applications")
	// ErrDenied: the user did not allow the filter configuration.
	ErrDenied = native.NewError("denied")
)
