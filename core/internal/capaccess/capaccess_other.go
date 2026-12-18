//go:build !windows

package capaccess

// Supported: only Windows keeps this record (macOS keeps camera and
// microphone use in its unified log and TCC database, not read yet).
const Supported = false

// Read is only implemented on Windows.
func Read() []Entry { return nil }
