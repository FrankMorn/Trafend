package persist

import (
	"os"
	"strings"
)

// Program is what a command line runs.
type Program struct {
	Path string // the program file
	// Target is the file the program is told to run, when it is a host
	// for something else: the DLL of rundll32 or regsvr32, the script of
	// wscript, mshta or powershell -File, a service's ServiceDll.
	Target string
	Args   string
}

// File is the file that says who made the entry: the target when there
// is one.
func (p Program) File() string {
	if p.Target != "" {
		return p.Target
	}
	return p.Path
}

// Env looks up environment variables for a user: their own profile
// folders in place of the service's.
func Env(profile string) func(string) string {
	return func(name string) string {
		if profile != "" {
			switch strings.ToUpper(name) {
			case "USERPROFILE":
				return profile
			case "APPDATA":
				return profile + `\AppData\Roaming`
			case "LOCALAPPDATA":
				return profile + `\AppData\Local`
			case "TEMP", "TMP":
				return profile + `\AppData\Local\Temp`
			}
		}
		return os.Getenv(name)
	}
}

// exts are the extensions that end an unquoted program path with spaces.
var exts = []string{".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".scr", ".dll", ".cpl", ".lnk", ".msc", ".pif"}

// Resolve finds the program file of a command line as Windows writes
// them in Run keys, services and tasks: quoted or not, with environment
// variables, \SystemRoot\ and \??\ prefixes, bare names from System32,
// and rundll32 or script hosts in front of the real thing.
func Resolve(cmd string, env func(string) string) Program {
	prog, args := split(strings.TrimSpace(cmd))
	p := Program{Path: expand(prog, env), Args: args}
	switch base(p.Path) {
	case "rundll32":
		t, _ := split(args)
		if i := strings.IndexByte(t, ','); i >= 0 {
			t = t[:i]
		}
		p.Target = expand(strings.Trim(t, `"`), env)
	case "regsvr32", "wscript", "cscript", "mshta":
		for _, a := range fields(args) {
			if strings.HasPrefix(a, "/") || strings.HasPrefix(a, "-") {
				continue
			}
			if strings.Contains(a, "://") || strings.Contains(strings.ToLower(a), "script:") {
				break // a URL or inline script: no file
			}
			p.Target = expand(a, env)
			break
		}
	case "powershell", "pwsh":
		fs := fields(args)
		for i, a := range fs {
			if (strings.EqualFold(a, "-file") || strings.EqualFold(a, "-f")) && i+1 < len(fs) {
				p.Target = expand(fs[i+1], env)
				break
			}
		}
	}
	return p
}

// split cuts a command line into the program and the rest. An unquoted
// program may have spaces when it ends in a known extension
// (C:\Program Files\Foo\foo.exe -x).
func split(cmd string) (prog, args string) {
	if strings.HasPrefix(cmd, `"`) {
		if i := strings.IndexByte(cmd[1:], '"'); i >= 0 {
			return cmd[1 : i+1], strings.TrimSpace(cmd[i+2:])
		}
		return strings.Trim(cmd, `"`), ""
	}
	if first, _, _ := strings.Cut(cmd, " "); !strings.ContainsAny(first, `\/`) {
		return first, strings.TrimSpace(cmd[len(first):]) // a bare name: rundll32 x.dll,Entry
	}
	low := strings.ToLower(cmd)
	end := -1
	for _, x := range exts {
		for from := 0; ; {
			i := strings.Index(low[from:], x)
			if i < 0 {
				break
			}
			e := from + i + len(x)
			if e == len(low) || low[e] == ' ' || low[e] == ',' || low[e] == '\t' {
				if end < 0 || e < end {
					end = e
				}
				break
			}
			from = e
		}
	}
	if end < 0 {
		end = strings.IndexAny(cmd, " \t")
		if end < 0 {
			end = len(cmd)
		}
	}
	return cmd[:end], strings.TrimSpace(cmd[end:])
}

// fields splits arguments at spaces, keeping quoted parts together.
func fields(s string) []string {
	var out []string
	var b strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
		case (r == ' ' || r == '\t') && !quoted:
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// expand makes a written path a real one.
func expand(p string, env func(string) string) string {
	p = strings.Trim(strings.TrimSpace(p), `"`)
	if p == "" {
		return ""
	}
	p = expandVars(p, env)
	low := strings.ToLower(p)
	root := env("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	switch {
	case strings.HasPrefix(low, `\??\`):
		p = p[4:]
	case strings.HasPrefix(low, `\systemroot\`):
		p = root + p[len(`\systemroot`):]
	case strings.HasPrefix(low, `system32\`), strings.HasPrefix(low, `syswow64\`):
		p = root + `\` + p
	case !strings.ContainsAny(p, `\/`):
		// a bare name: Windows finds it in System32
		if !strings.Contains(p, ".") {
			p += ".exe"
		}
		p = root + `\System32\` + p
	}
	return clean(strings.ReplaceAll(p, `/`, `\`))
}

// clean drops . and .. from a Windows path.
func clean(p string) string {
	if !strings.Contains(p, `.\`) {
		return p
	}
	var parts []string
	for i, s := range strings.Split(p, `\`) {
		switch {
		case s == "." || (s == "" && i > 0 && len(parts) > 0 && parts[len(parts)-1] != ""):
		case s == ".." && len(parts) > 1:
			parts = parts[:len(parts)-1]
		default:
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, `\`)
}

// expandVars replaces %NAME% with its value; unknown names stay.
func expandVars(s string, env func(string) string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			break
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			break
		}
		name := s[i+1 : i+1+j]
		b.WriteString(s[:i])
		if v := env(name); v != "" && name != "" {
			b.WriteString(v)
		} else {
			b.WriteString(s[i : i+j+2])
		}
		s = s[i+j+2:]
	}
	b.WriteString(s)
	return b.String()
}

// base is a program's file name in lower case without .exe.
func base(path string) string {
	b := strings.ToLower(path)
	if i := strings.LastIndexAny(b, `\/`); i >= 0 {
		b = b[i+1:]
	}
	return strings.TrimSuffix(b, ".exe")
}
