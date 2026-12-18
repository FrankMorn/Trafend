//go:build !windows

package windivert

import (
	"errors"
	"log/slog"

	"trafend.local/core/internal/platform"
)

// New is only available on Windows.
func New(dir string, log *slog.Logger) (platform.Interceptor, error) {
	return nil, errors.New("WinDivert is Windows only")
}

// ErrNeedAdmin matches the Windows error.
var ErrNeedAdmin = errors.New("需要以管理员身份运行才能加载 WinDivert 驱动")

var (
	ErrFilesMissing  = errors.New("WinDivert 文件不见了")
	ErrDriverBlocked = errors.New("拦截驱动被阻止加载")
)

// FileInfo is only known on Windows.
func FileInfo(string) (signer, product, company string) { return "", "", "" }

// NewWFP is only available on Windows.
func NewWFP(log *slog.Logger) (platform.Interceptor, error) {
	return nil, errors.New("WFP is Windows only")
}
