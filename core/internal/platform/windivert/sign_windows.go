//go:build windows

package windivert

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ---- Authenticode signer ----

var (
	crypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procCryptMsgGetParam = crypt32.NewProc("CryptMsgGetParam")
	procCryptMsgClose    = crypt32.NewProc("CryptMsgClose")
)

const (
	certQueryObjectFile       = 1
	certQueryFormatFlagBinary = 2
	cmsgSignerInfoParam       = 6
	encoding                  = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING
)

type blob struct {
	Size uint32
	Data *byte
}

// cmsgSignerInfo is the start of CMSG_SIGNER_INFO.
type cmsgSignerInfo struct {
	Version      uint32
	Issuer       blob
	SerialNumber blob
}

// certInfo is CERT_INFO; CERT_FIND_SUBJECT_CERT reads Issuer and
// SerialNumber.
type certInfo struct {
	Version             uint32
	SerialNumber        blob
	SigAlgObjID         *byte
	SigAlgParams        blob
	Issuer              blob
	NotBefore, NotAfter windows.Filetime
	Subject             blob
	PubKeyAlgObjID      *byte
	PubKeyAlgParams     blob
	PubKey              blob
	PubKeyUnused        uint32
	IssuerUniqueID      blob
	IssuerUniqueUnused  uint32
	SubjectUniqueID     blob
	SubjectUniqueUnused uint32
	ExtensionCount      uint32
	Extensions          uintptr
}

type signerCached struct {
	mod  time.Time
	size int64
	name string
}

var (
	signersMu sync.Mutex
	signers   = map[string]signerCached{}
)

// signerOf is the name of who signed the executable (the certificate's
// subject, e.g. "Google LLC"), if its embedded Authenticode signature is
// valid; "" for unsigned or badly signed files. Revocation is not checked
// (no network call while a connection waits). Cached by size and mtime.
func signerOf(path string) string {
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	key := strings.ToLower(path)
	signersMu.Lock()
	c, ok := signers[key]
	signersMu.Unlock()
	if ok && c.mod.Equal(st.ModTime()) && c.size == st.Size() {
		return c.name
	}
	name := ""
	if verifyFile(path) {
		name = certSubject(path)
	}
	signersMu.Lock()
	if len(signers) > 4096 {
		signers = map[string]signerCached{}
	}
	signers[key] = signerCached{st.ModTime(), st.Size(), name}
	signersMu.Unlock()
	return name
}

// verifyFile checks the embedded signature with WinVerifyTrust.
func verifyFile(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fi),
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	return err == nil
}

// certSubject reads the signer certificate's display name.
func certSubject(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	var enc, ct, ft uint32
	var store, msg windows.Handle
	if err := windows.CryptQueryObject(certQueryObjectFile, unsafe.Pointer(p), windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
		certQueryFormatFlagBinary, 0, &enc, &ct, &ft, &store, &msg, nil); err != nil {
		return ""
	}
	defer windows.CertCloseStore(store, 0)
	defer procCryptMsgClose.Call(uintptr(msg))
	var size uint32
	if r, _, _ := procCryptMsgGetParam.Call(uintptr(msg), cmsgSignerInfoParam, 0, 0, uintptr(unsafe.Pointer(&size))); r == 0 || size < uint32(unsafe.Sizeof(cmsgSignerInfo{})) {
		return ""
	}
	buf := make([]byte, size)
	if r, _, _ := procCryptMsgGetParam.Call(uintptr(msg), cmsgSignerInfoParam, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r == 0 {
		return ""
	}
	si := (*cmsgSignerInfo)(unsafe.Pointer(&buf[0]))
	ci := certInfo{Issuer: si.Issuer, SerialNumber: si.SerialNumber}
	cert, err := windows.CertFindCertificateInStore(store, encoding, 0, windows.CERT_FIND_SUBJECT_CERT, unsafe.Pointer(&ci), nil)
	if err != nil || cert == nil {
		return ""
	}
	defer windows.CertFreeCertificateContext(cert)
	n := windows.CertGetNameString(cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, nil, 0)
	if n <= 1 {
		return ""
	}
	name := make([]uint16, n)
	windows.CertGetNameString(cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &name[0], n)
	return strings.TrimSpace(windows.UTF16ToString(name))
}

// ---- install root ----

// installRoot is the folder an application is installed in, below the
// usual bases: C:\Program Files\Google\Chrome for
// C:\Program Files\Google\Chrome\Application\chrome.exe, and
// ...\AppData\Local\Lark for ...\AppData\Local\Lark\app\aha_doctor\aha_doctor.exe.
// A vendor folder (Google, Microsoft) counts with the product folder below
// it. Version folders further down do not matter, so updates keep the root.
// Elsewhere the executable's own folder is the root. The result is lower
// case with forward slashes.
func installRoot(path, signer string) string {
	segs := strings.Split(strings.ToLower(filepath.ToSlash(filepath.Clean(path))), "/")
	if len(segs) < 3 {
		return strings.Join(segs[:len(segs)-1], "/")
	}
	base := -1 // index of the first segment below the base
	switch {
	case strings.HasPrefix(segs[1], "program files"), segs[1] == "programdata":
		base = 2
	case segs[1] == "users" && len(segs) > 4 && segs[3] == "appdata":
		base = 5
		if len(segs) > 6 && segs[4] == "local" && segs[5] == "programs" {
			base = 6
		}
	}
	dirs := len(segs) - 1 // the last segment is the file
	if base < 0 || base >= dirs {
		return strings.Join(segs[:dirs], "/")
	}
	end := base + 1
	if end < dirs && vendorFolder(segs[base], signer) && !versionFolder.MatchString(segs[end]) {
		end++
	}
	return strings.Join(segs[:end], "/")
}

// versionFolder matches folders named after a version: 1.2.3, app-1.0.9.
var versionFolder = regexp.MustCompile(`^(app-|v)?\d+(\.\d+)+`)

// vendorFolder: the folder is named like the signer ("google" for "Google
// LLC"), so the product is in the next folder.
func vendorFolder(folder, signer string) bool {
	f := squash(folder)
	s := squash(signer)
	return len(f) >= 3 && s != "" && strings.HasPrefix(s, f)
}

func squash(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r != ' ' && r != '.' && r != ',' && r != '-' && r != '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// FileInfo is who signed an executable and what its version resource
// says it is (for the privacy check).
func FileInfo(path string) (signer, product, company string) {
	_, product, company = versionInfo(path)
	return signerOf(path), product, company
}
