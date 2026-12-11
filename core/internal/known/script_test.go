package known

import "testing"

func TestScript(t *testing.T) {
	root := "/work"
	proj := root + "/btlab"
	loose := root + "/loose"
	saved := exists
	defer func() { exists = saved }()
	exists = func(p string) bool { return p == proj+"/pyproject.toml" }

	py := "/opt/python/bin/python3.14"
	for _, c := range []struct {
		exe, cmd, dir  string
		label, project string
	}{
		{py, py + " " + proj + "/.venv/bin/btlab watch --every 30", "/", "btlab watch", proj},
		{py, "python3 src/pkg/main.py --x", proj, "main.py", proj},
		{py, "python3 -u " + loose + "/job.py fetch", "/", "job.py fetch", loose},
		{py, "python3 -m pip install requests", proj + "/src", "pip install", proj},
		{py, "python3 -c print(1)", "/", "python3 -c", ""},
		{py, "python3", "/Users/someone", "python3", ""},
		{"/usr/local/bin/node", "node --require x " + proj + "/node_modules/.bin/vite dev", "/", "vite dev", proj},
		{"/usr/local/go/bin/go", "go run ./cmd/x", proj, "go run", proj},
	} {
		label, project := Script(c.exe, c.cmd, c.dir)
		if label != c.label || project != c.project {
			t.Errorf("Script(%q, %q) = %q, %q; want %q, %q", c.cmd, c.dir, label, project, c.label, c.project)
		}
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"app --token abc --x 1":                            "app --token … --x 1",
		"app --api-key=xyz":                                "app --api-key=…",
		"curl -H sk-ant-123":                               "curl -H …",
		"app KEY=ghp_abcdef run":                           "app KEY=… run",
		"btlab watch --every 30":                           "btlab watch --every 30",
		"/Users/a/project/otosan/otosan-otoku-skills/data": "/Users/a/project/otosan/otosan-otoku-skills/data",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}
