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
		"app --token abc --x 1":  "app --token … --x 1",
		"app --api-key=xyz":      "app --api-key=…",
		"curl -H sk-ant-123":     "curl -H …",
		"app KEY=ghp_abcdef run": "app KEY=… run",
		"btlab watch --every 30": "btlab watch --every 30",

		"curl https://a.example/v1?token=abc123&page=2":              "curl https://a.example/v1?token=…&page=2",
		"curl https://a.example/f?page=2&X-Amz-Signature=ab12":       "curl https://a.example/f?page=2&X-Amz-Signature=…",
		"curl https://joe:hunter2@a.example/x":                       "curl https://…@a.example/x",
		"psql postgres://u:p@ss@db:5432/x":                           "psql postgres://…@db:5432/x",
		"curl -u joe:hunter2 https://a.example":                      "curl -u joe:… https://a.example",
		"curl -ujoe:hunter2 https://a.example":                       "curl -ujoe:… https://a.example",
		"curl -H Authorization: Bearer short12 https://a.example":    "curl -H Authorization: … https://a.example",
		"curl -H X-Api-Key:short12 -v https://a.example":             "curl -H X-Api-Key: … -v https://a.example",
		"curl -H \"Cookie: a=1; b=2\" https://a.example":             "curl -H \"Cookie: … https://a.example",
		`curl -d {"user":"joe","password":"two words"} https://a.ex`: `curl -d {"user":"joe","password":…} https://a.ex`,
		"/opt/bin/mysql -uroot -phunter2 shop":                       "/opt/bin/mysql -uroot -p… shop",
		"sshpass -p hunter2 ssh joe@host":                            "sshpass -p … ssh joe@host",
		// nothing secret: as it was
		"curl https://a.example/list?page=2&sort=name":     "curl https://a.example/list?page=2&sort=name",
		"git clone git@github.com:a/b.git":                 "git clone git@github.com:a/b.git",
		"ssh -p 2222 joe@host":                             "ssh -p 2222 joe@host",
		"docker run -p 80:80 nginx":                        "docker run -p 80:80 nginx",
		"python -u main.py":                                "python -u main.py",
		"/Users/a/project/otosan/otosan-otoku-skills/data": "/Users/a/project/otosan/otosan-otoku-skills/data",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
		if again := Redact(want); again != want {
			t.Errorf("redacted twice: %q → %q", want, again)
		}
	}
}
