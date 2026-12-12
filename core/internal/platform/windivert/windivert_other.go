//go:build !windows

package windivert

import (
	"errors"
	"log/slog"

	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/l10n"
)

// New is only available on Windows.
func New(dir string, log *slog.Logger) (platform.Interceptor, error) {
	return nil, errors.New("WinDivert is Windows only")
}

// ErrNeedAdmin matches the Windows error.
var ErrNeedAdmin error = msgError(l10n.N("需要以管理员身份运行才能加载 WinDivert 驱动"))

var (
	ErrFilesMissing  error = msgError(l10n.N("WinDivert 文件不见了"))
	ErrDriverBlocked error = msgError(l10n.N("拦截驱动被阻止加载"))
)

// FileInfo is only known on Windows.
func FileInfo(string) (signer, product, company string) { return "", "", "" }
