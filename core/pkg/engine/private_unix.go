//go:build unix

package engine

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// PrivateDir closes the data folder and what is in it to everyone but its
// owner: the history says where every program went. Files made from now on
// by this process are its owner's only, too.
func PrivateDir(dir string) error {
	syscall.Umask(0o077)
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			return os.Chmod(path, 0o700)
		case d.Type().IsRegular(): // not through a link
			return os.Chmod(path, 0o600)
		}
		return nil
	})
}
