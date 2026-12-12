package privacy

// Parsing what macOS tools print (inventory_darwin.go runs them). Kept
// free of build tags so the tests run everywhere.

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"encoding/xml"
	"io"
	"net/url"
	"strings"

	"trafend.local/core/pkg/l10n"
)

// plistInfo reads the top-level string values of an XML property list,
// and the first of ProgramArguments. A binary one ("bplist00") gives nil:
// the caller converts it with plutil first.
func plistInfo(data []byte) map[string]string {
	if !bytes.Contains(data[:min(len(data), 512)], []byte("<plist")) {
		return nil
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	out := map[string]string{}
	depth, key := 0, ""
	inArgs := false
	for {
		tok, err := d.Token()
		if err == io.EOF || err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			switch t.Name.Local {
			case "key":
				var s string
				if d.DecodeElement(&s, &t) == nil {
					depth--
					if depth == 2 { // plist > dict > key
						key = s
					}
				}
			case "string":
				var s string
				if d.DecodeElement(&s, &t) == nil {
					depth--
					if depth == 2 && key != "" {
						out[key] = s
						key = ""
					} else if inArgs && out["ProgramArguments"] == "" {
						out["ProgramArguments"] = s
					}
				}
			case "array":
				inArgs = depth == 3 && key == "ProgramArguments"
				if depth == 3 {
					key = ""
				}
			default:
				if depth == 3 {
					key = "" // a value that is not a string
				}
			}
		case xml.EndElement:
			if t.Name.Local == "array" {
				inArgs = false
			}
			depth--
		}
	}
	return out
}

// launchdProgram is what a launchd job runs.
func launchdProgram(p map[string]string) string {
	if p["Program"] != "" {
		return p["Program"]
	}
	return p["ProgramArguments"]
}

// parseSysexts reads `systemextensionsctl list`: endpoint-security and
// network extensions, which see every program start or every connection.
// Driver extensions (hardware) are left out.
func parseSysexts(out string) []Hook {
	var hooks []Hook
	kind := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "---") {
			switch {
			case strings.Contains(l, "endpoint_security"):
				kind = "es"
			case strings.Contains(l, "network_extension"):
				kind = "ne"
			default:
				kind = ""
			}
			continue
		}
		f := strings.Split(l, "\t")
		if kind == "" || len(f) < 5 || f[2] == "teamID" || !strings.Contains(l, "activated") {
			continue
		}
		id := f[3]
		if i := strings.Index(id, " ("); i >= 0 {
			id = id[:i]
		}
		name := f[4]
		if i := strings.Index(name, "\t["); i >= 0 {
			name = name[:i]
		}
		hooks = append(hooks, Hook{Kind: kind, Name: id, Display: strings.TrimSpace(name), Team: strings.TrimSpace(f[2])})
	}
	return hooks
}

// parseKexts reads `kmutil showloaded --list-only`: the loaded kernel
// extensions that are not Apple's.
func parseKexts(out string) []Hook {
	var hooks []Hook
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		for i, w := range f {
			if i+1 < len(f) && strings.HasPrefix(f[i+1], "(") && strings.Count(w, ".") >= 2 {
				if !strings.HasPrefix(w, "com.apple.") {
					hooks = append(hooks, Hook{Kind: "kext", Name: w})
				}
				break
			}
		}
	}
	return hooks
}

// parseEnrollment reads `profiles status -type enrollment`: the MDM
// server's host, or "" when not enrolled.
func parseEnrollment(out string) string {
	enrolled, server, dep := false, "", false
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "MDM enrollment":
			enrolled = strings.HasPrefix(v, "Yes")
		case "Enrolled via DEP":
			dep = strings.HasPrefix(v, "Yes")
		case "MDM server":
			if u, err := url.Parse(v); err == nil && u.Host != "" {
				server = u.Host
			}
		}
	}
	if !enrolled {
		return ""
	}
	if server == "" {
		server = l10n.T("一个设备管理（MDM）服务器")
	}
	if dep {
		server += l10n.T("（Apple 自动设备注册：开机时就登记了）")
	}
	return server
}

// parseADDomain reads `dsconfigad -show`.
func parseADDomain(out string) string {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if ok && strings.TrimSpace(k) == "Active Directory Domain" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// parseCodesign reads `codesign -dvv`: who signed it, as "Developer ID
// Application: Company (TEAMID)", or the team ID alone.
func parseCodesign(out string) string {
	team := ""
	for _, l := range strings.Split(out, "\n") {
		if a, ok := strings.CutPrefix(l, "Authority="); ok {
			return a
		}
		if t, ok := strings.CutPrefix(l, "TeamIdentifier="); ok && t != "not set" {
			team = t
		}
	}
	if team != "" {
		return "(" + team + ")"
	}
	return ""
}

// parsePEMs reads the certificates `security find-certificate -a -p`
// prints that are their own issuer (roots).
func parsePEMs(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return out
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil && bytes.Equal(c.RawSubject, c.RawIssuer) {
			out = append(out, c)
		}
	}
}

// appleSystem: paths that hold only Apple's own programs, so not worth
// asking codesign about.
func appleSystem(p string) bool {
	for _, pre := range []string{"/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/", "/private/var/db/", "/Applications/Safari.app"} {
		if strings.HasPrefix(p, pre) && !strings.HasPrefix(p, "/usr/local/") {
			return true
		}
	}
	return false
}
