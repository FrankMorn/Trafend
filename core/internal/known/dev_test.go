package known

import "testing"

func TestToolchain(t *testing.T) {
	for p, want := range map[string]string{
		`C:\Users\a\AppData\Local\Programs\Python\Python312\python.exe`:                       "python",
		`C:\Users\a\AppData\Local\Programs\Python\Python313\pythonw.exe`:                      "python",
		`C:\Users\a\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.27.3.windows-amd64\bin\go.exe`: "go",
		`C:\Program Files\Go\bin\go.exe`:                                                      "go",
		`C:\Users\a\AppData\Roaming\nvm\v20.11.0\node.exe`:                                    "node",
		`/opt/homebrew/bin/python3.12`:                                                        "python",
		`C:\Users\a\Downloads\python.exe`:                                                     "",
		`C:\Program Files\Google\Chrome\Application\chrome.exe`:                               "",
		`C:\Users\a\AppData\Local\Temp\go-build123\b001\exe\main.exe`:                         "",
	} {
		got, ok := Toolchain(p)
		if (want == "") == ok || got.Key != want {
			t.Errorf("Toolchain(%q) = %q, %v", p, got.Key, ok)
		}
	}
	for p, want := range map[string]bool{
		`C:\Users\a\AppData\Local\Temp\go-build123\b001\exe\main.exe`: true,
		`D:\code\app\target\debug\app.exe`:                            true,
		`C:\Program Files\App\app.exe`:                                false,
	} {
		if DevBuild(p) != want {
			t.Errorf("DevBuild(%q) != %v", p, want)
		}
	}
	for d, want := range map[string]bool{"proxy.golang.org": true, "files.pythonhosted.org": true, "goproxy.cn": true,
		"x.registry.npmmirror.com": true, "evilgithub.com": false, "example.com": false} {
		if Registry(d) != want {
			t.Errorf("Registry(%q) != %v", d, want)
		}
	}
}
