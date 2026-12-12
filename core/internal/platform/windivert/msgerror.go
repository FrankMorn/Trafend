package windivert

import "trafend.local/core/pkg/l10n"

// msgError is an error whose message is a Chinese text, said in the
// language in use when the error is read (the errors are made before the
// language is known).
type msgError string

func (e msgError) Error() string { return l10n.T(string(e)) }
