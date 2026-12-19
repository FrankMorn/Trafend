// Package l10ncheck checks Trafend's translations: a package of its own, so
// that it runs while other parts of the app do not build.
package l10ncheck

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"trafend.local/core/pkg/l10n"
)

// TestCatalogs checks that Trafend says everything in English and Japanese:
// every text given to l10n.T, Tf, Tn and N has a translation in both, with
// the same format verbs, and no Chinese literal is left outside them (a line
// that must keep its Chinese says "l10n:keep" in a comment). The texts of the
// built-in catalog's data (core/internal/catalog/data) are said with T where
// they are shown, so each of them needs its translations too.
func TestCatalogs(t *testing.T) {
	if err := l10n.Register(os.DirFS(appDir), "l10n"); err != nil {
		t.Fatal(err)
	}
	conflicts(t)
	var missing, untranslated, verbs []string
	used := map[string]bool{}
	check := func(pos, zh string, format bool) {
		used[zh] = true
		for _, lang := range []string{l10n.English, l10n.Japanese} {
			forms := l10n.Entries(lang)[zh]
			if forms == nil {
				missing = append(missing, lang+" "+pos+" "+strconv.Quote(zh))
				continue
			}
			if !format {
				continue
			}
			for _, f := range forms {
				if !sameVerbs(zh, f) {
					verbs = append(verbs, lang+" "+pos+" "+strconv.Quote(zh)+" → "+strconv.Quote(f))
				}
			}
		}
	}
	for _, root := range []string{appDir, coreDir} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && p != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			keep := map[int]bool{}
			for _, cg := range f.Comments {
				for _, c := range cg.List {
					if strings.Contains(c.Text, "l10n:keep") {
						keep[fset.Position(c.Pos()).Line] = true
					}
				}
			}
			said := map[*ast.BasicLit]bool{}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "l10n" {
					return true
				}
				arg := 0
				switch sel.Sel.Name {
				case "T", "Tf", "N":
				case "Tn":
					arg = 1
				case "C":
					arg = 1
				default:
					return true
				}
				if len(call.Args) <= arg {
					return true
				}
				lit, ok := call.Args[arg].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				said[lit] = true
				if sel.Sel.Name == "C" {
					if ctx, ok := call.Args[0].(*ast.BasicLit); ok {
						if c, err := strconv.Unquote(ctx.Value); err == nil {
							s += "#" + c
						}
					}
				}
				check(fset.Position(lit.Pos()).String(), s, sel.Sel.Name == "Tf" || sel.Sel.Name == "Tn")
				return true
			})
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING || said[lit] {
					return true
				}
				pos := fset.Position(lit.Pos())
				if keep[pos.Line] {
					return true
				}
				if s, err := strconv.Unquote(lit.Value); err == nil && hasHan(s) {
					untranslated = append(untranslated, pos.String()+" "+lit.Value)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// The built-in catalog's data.
	files, _ := filepath.Glob(filepath.Join(coreDir, "internal/catalog/data/*.json"))
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(p, err)
		}
		walkData(v, "", func(where, s string) { check(filepath.Base(p)+" "+where, s, false) })
	}

	report := func(what string, list []string) {
		if len(list) == 0 {
			return
		}
		slices.Sort(list)
		list = slices.Compact(list)
		// L10N_ONLY=home.go,risk.go reports only those files' problems
		if only := os.Getenv("L10N_ONLY"); only != "" {
			list = slices.DeleteFunc(list, func(l string) bool {
				for _, o := range strings.Split(only, ",") {
					if strings.Contains(l, o) {
						return false
					}
				}
				return true
			})
			if len(list) == 0 {
				return
			}
		}
		t.Errorf("%s (%d):\n  %s", what, len(list), strings.Join(list, "\n  "))
	}
	report("texts without a translation", missing)
	report("translations whose format verbs differ", verbs)
	report("Chinese literals outside l10n.T/Tf/Tn/N (add `// l10n:keep` if they must stay)", untranslated)

	if testing.Verbose() {
		for _, lang := range []string{l10n.English, l10n.Japanese} {
			var unused []string
			for k := range l10n.Entries(lang) {
				if !used[k] {
					unused = append(unused, strconv.Quote(k))
				}
			}
			slices.Sort(unused)
			if len(unused) > 0 {
				t.Logf("%s: %d entries no code or data uses:\n  %s", lang, len(unused), strings.Join(unused, "\n  "))
			}
		}
	}
}

const (
	appDir  = "../.."
	coreDir = "../../../core"
)

// conflicts fails when two catalog files of a language translate a text
// apart: one of them would win at random.
func conflicts(t *testing.T) {
	seen := map[string]map[string]string{} // lang → text → file
	vals := map[string]map[string]string{}
	for _, dir := range []string{filepath.Join(appDir, "l10n"), filepath.Join(coreDir, "pkg/l10n/catalog")} {
		files, _ := filepath.Glob(filepath.Join(dir, "*", "*.json"))
		for _, p := range files {
			lang := filepath.Base(filepath.Dir(p))
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				t.Errorf("%s: %v", p, err)
				continue
			}
			if seen[lang] == nil {
				seen[lang], vals[lang] = map[string]string{}, map[string]string{}
			}
			for k, v := range m {
				b, _ := json.Marshal(v)
				if f, ok := seen[lang][k]; ok && vals[lang][k] != string(b) {
					t.Errorf("%s: %q is translated apart in %s and %s", lang, k, f, p)
				}
				seen[lang][k], vals[lang][k] = p, string(b)
			}
		}
	}
}

// dataNotes are the fields of the catalog's data that are not texts the
// user sees: notes for its editors, and what Trafend matches programs,
// certificates and addresses by.
var dataNotes = map[string]bool{"about": true, "evidence": true, "updated": true,
	"marks": true, "interceptors": true, "avInterceptors": true, "pluginRoots": true,
	"ordinaryNames": true, "urls": true, "keep": true}

// walkData calls fn with every Chinese text of a catalog's data, object keys
// included, but not the notes.
func walkData(v any, where string, fn func(where, s string)) {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			if dataNotes[k] {
				continue
			}
			if hasHan(k) {
				fn(where+"/"+k, k)
			}
			walkData(e, where+"/"+k, fn)
		}
	case []any:
		for i, e := range v {
			walkData(e, where+"/"+strconv.Itoa(i), fn)
		}
	case string:
		if hasHan(v) {
			fn(where, v)
		}
	}
}

func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

var verbRE = regexp.MustCompile(`%(\[\d+\])?[-+# 0]*\d*(\.\d+)?[a-zA-Z%]`)

// sameVerbs reports whether a translation formats the arguments of zh: the
// same verbs, in any order when they are indexed.
func sameVerbs(zh, tr string) bool {
	return slices.Equal(verbList(zh), verbList(tr))
}

func verbList(s string) []string {
	var out []string
	next := 1
	for _, m := range verbRE.FindAllStringSubmatch(s, -1) {
		v := m[0]
		if strings.HasSuffix(v, "%") {
			continue
		}
		i := next
		if m[1] != "" {
			i, _ = strconv.Atoi(strings.Trim(m[1], "[]"))
		}
		next = i + 1
		out = append(out, strconv.Itoa(i)+":"+v[len(v)-1:])
	}
	slices.Sort(out)
	return out
}
