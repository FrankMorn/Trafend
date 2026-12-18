//go:build !windows

package winfw

import (
	"errors"
	"log/slog"

	"trafend.local/core/internal/platform"
)

// ErrNeedAdmin matches the Windows error.
var ErrNeedAdmin = errors.New("需要以管理员身份运行才能拦截联网")

// NewWFP is only available on Windows.
func NewWFP(log *slog.Logger) (platform.Interceptor, error) {
	return nil, errors.New("WFP is Windows only")
}

// FileInfo is only known on Windows.
func FileInfo(string) (signer, product, company string) { return "", "", "" }
