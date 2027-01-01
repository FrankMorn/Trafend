package known

import (
	"os"
	"path"
	"regexp"
	"strings"
)

// Script says what a toolchain process runs: a short label for people
// ("btlab watch", "manage.py runserver", "go run") and the project folder
// it belongs to, so each project can be its own app. cmdline is the
// arguments joined by spaces, dir the process's working folder. project is
// "" when there is none worth telling apart: a REPL in the home folder, a
// job launchd started in /.
func Script(exe, cmdline, dir string) (label, project string) {
	args := strings.Fields(strings.ReplaceAll(cmdline, "\\", "/"))
	dir = strings.ReplaceAll(dir, "\\", "/")
	if len(args) == 0 {
		return "", "" // the platform cannot tell
	}
	name := exeName(exe)
	interp := pythonExe.MatchString(name) || name == "py" || name == "node" || name == "bun" || name == "deno" ||
		name == "ruby" || name == "perl" || name == "php"
	if !interp {
		// go run, cargo run, npm start: the subcommand, in the folder
		label = exeName(args[0])
		if sub := firstWord(args[1:]); sub != "" {
			label += " " + sub
		}
		return label, projectOf(dir)
	}
	rest := args[1:]
	for len(rest) > 0 {
		a := rest[0]
		rest = rest[1:]
		switch {
		case a == "-m" && len(rest) > 0: // python -m module
			label = rest[0]
			if sub := firstWord(rest[1:]); sub != "" {
				label += " " + sub
			}
			return label, projectOf(dir)
		case a == "-c" || a == "-e" || a == "--eval" || a == "-p" || a == "--print":
			return path.Base(args[0]) + " " + a, projectOf(dir)
		case a == "-W" || a == "-X" || a == "-r" || a == "--require" || a == "--import" || a == "--loader":
			if len(rest) > 0 {
				rest = rest[1:]
			}
		case a == "run" && (name == "deno" || name == "bun"):
		case strings.HasPrefix(a, "-"):
		default:
			script := a
			if !path.IsAbs(script) && dir != "" {
				script = path.Join(dir, script)
			}
			label = path.Base(script)
			if sub := firstWord(rest); sub != "" {
				label += " " + sub
			}
			// a tool installed into a project's environment:
			// btlab/.venv/bin/btlab, app/node_modules/.bin/vite
			for _, env := range []string{"/.venv/", "/venv/", "/node_modules/"} {
				if i := strings.Index(script, env); i > 0 {
					return label, keep(script[:i])
				}
			}
			if p := projectOf(path.Dir(script)); p != "" {
				return label, p
			}
			return label, keep(path.Dir(script))
		}
	}
	return path.Base(args[0]), projectOf(dir) // a REPL
}

// firstWord is the first argument when it reads as a subcommand (watch,
// runserver), not a flag, path or value.
func firstWord(args []string) string {
	if len(args) == 0 {
		return ""
	}
	a := args[0]
	if len(a) > 24 || !subcommand.MatchString(a) {
		return ""
	}
	return a
}

var subcommand = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_:-]*$`)

// projectMarkers are files at the top of a project.
var projectMarkers = []string{".git", "pyproject.toml", "package.json", "go.mod", "Cargo.toml", "setup.py",
	"requirements.txt", "Gemfile", "composer.json", "deno.json"}

// exists reports a file (a variable for tests).
var exists = func(p string) bool { _, err := os.Stat(p); return err == nil }

// projectOf is the project folder dir is in: the nearest folder with a
// project marker, up to eight levels up and not above the home folder.
func projectOf(dir string) string {
	dir = keep(dir)
	for d, i := dir, 0; d != "" && i < 8; i++ {
		if home(d) {
			break
		}
		for _, m := range projectMarkers {
			if exists(d + "/" + m) {
				return d
			}
		}
		parent := path.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return ""
}

// keep is a folder worth telling apart, cleaned: not /, not a home folder,
// not a system or temporary folder.
func keep(dir string) string {
	if dir == "" || !strings.HasPrefix(dir, "/") && !(len(dir) > 2 && dir[1] == ':') {
		return ""
	}
	dir = path.Clean(dir)
	if dir == "/" || home(dir) || len(dir) == 2 && dir[1] == ':' {
		return ""
	}
	l := strings.ToLower(dir)
	for _, p := range []string{"/usr/", "/system/", "/library/", "/private/", "/var/", "/tmp/", "/bin/", "/sbin/", "/opt/homebrew/"} {
		if strings.HasPrefix(l+"/", p) {
			return ""
		}
	}
	return dir
}

// home reports a home folder or the folder holding them.
func home(dir string) bool {
	l := strings.ToLower(path.Clean(dir))
	switch path.Dir(l) {
	case "/users", "/home", "c:/users":
		return true
	}
	return l == "/users" || l == "/home" || l == "c:/users" || l == "/root"
}

// secretArg matches arguments that carry a secret in their value.
var secretArg = regexp.MustCompile(`(?i)^(-{0,2}[a-z0-9_.-]*(token|secret|passw(or)?d|api[_-]?key|auth|credential|private[_-]?key)[a-z0-9_.-]*)(=.*)?$`)

// secretValue matches values that look like keys whatever their flag:
// sk-…, ghp_…, xoxb-…, long hex or base64.
var secretValue = regexp.MustCompile(`(?i)^(sk-|ghp_|gho_|github_pat_|xox[abp]-|AKIA)|^[A-Za-z0-9+_=-]{40,}$`)

// secretName is a name whose value is a secret, in a URL's query, a
// header or JSON.
const secretName = `[a-z0-9_.-]*(?:token|secret|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|auth|credential|private[_-]?key|signature|cookie|session)[a-z0-9_.-]*`

var (
	// scheme://user:password@host
	urlUser = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s?#]*@`)
	// ?token=…&sig=…; "key", "sig" and "code" alone are secrets too in a URL
	urlQuery = regexp.MustCompile(`(?i)([?&#](?:` + secretName + `|key|sig|code)=)[^&#\s"']+`)
	// {"password":"…"}
	jsonValue = regexp.MustCompile(`(?i)(["']` + secretName + `["']\s*:\s*)(?:"[^"]*"?|'[^']*'?|[^\s,}"']+)`)
	// Authorization: …, X-Api-Key:…
	header = regexp.MustCompile(`(?i)^["']?` + secretName + `:`)
	// Bearer …, Basic …
	scheme = regexp.MustCompile(`(?i)^["']?(bearer|basic)$`)
	// -uname:password, as curl takes it
	userArg = regexp.MustCompile(`^(-u|--user=|--proxy-user=)([^:\s]+):.+$`)
	// programs whose -p is a password written right after it
	dashP = map[string]bool{"mysql": true, "mysqldump": true, "mysqladmin": true, "mariadb": true, "mariadb-dump": true, "sshpass": true}
)

// Redact shortens a command line for the log and hides values that look
// like secrets: --token=…, --password …, key-like strings, a password or
// token in a URL, a header or JSON. Redacting twice changes nothing.
func Redact(cmdline string) string {
	cmdline = urlUser.ReplaceAllString(cmdline, "${1}…@")
	cmdline = urlQuery.ReplaceAllString(cmdline, "${1}…")
	cmdline = jsonValue.ReplaceAllString(cmdline, "${1}…")
	args := strings.Fields(cmdline)
	prog := ""
	if len(args) > 0 {
		prog = strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(args[0], `"`), `\`, "/"))), ".exe")
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := i+1 < len(args)
		switch {
		case header.MatchString(a) && !strings.Contains(a, "://"):
			// the value runs to the next option or the address
			args[i] = header.FindString(a)
			j := i + 1
			for j < len(args) && !strings.HasPrefix(args[j], "-") && !strings.Contains(args[j], "://") {
				j++
			}
			args = append(append(args[:i+1:i+1], "…"), args[j:]...)
			i++
			continue
		case scheme.MatchString(a) && next:
			args[i+1] = "…"
			i++
			continue
		case (a == "-u" || a == "-U" || a == "--user" || a == "--proxy-user") && next && !strings.Contains(args[i+1], "://"):
			if name, _, ok := strings.Cut(args[i+1], ":"); ok {
				args[i+1] = name + ":…"
				i++
				continue
			}
		case userArg.MatchString(a):
			args[i] = userArg.ReplaceAllString(a, "${1}${2}:…")
			continue
		case dashP[prog] && i > 0 && strings.HasPrefix(a, "-p"):
			if len(a) > 2 {
				args[i] = "-p…"
			} else if prog == "sshpass" && next {
				args[i+1] = "…"
				i++
			}
			continue
		}
		if m := secretArg.FindStringSubmatch(a); m != nil {
			if m[4] != "" {
				args[i] = m[1] + "=…"
			} else if strings.HasPrefix(a, "-") && next && !strings.HasPrefix(args[i+1], "-") {
				args[i+1] = "…"
				i++
			}
			continue
		}
		if k, v, ok := strings.Cut(a, "="); ok && secretValue.MatchString(v) {
			args[i] = k + "=…"
		} else if secretValue.MatchString(a) {
			args[i] = "…"
		}
	}
	out := strings.Join(args, " ")
	if r := []rune(out); len(r) > 300 {
		out = string(r[:300]) + "…"
	}
	return out
}
