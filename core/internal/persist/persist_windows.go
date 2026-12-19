//go:build windows

package persist

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// Supported reports that this platform is looked at.
const Supported = true

const (
	runKey     = `Software\Microsoft\Windows\CurrentVersion\Run`
	runOnceKey = `Software\Microsoft\Windows\CurrentVersion\RunOnce`
	runWow     = `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`
	runOnceWow = `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
	policyRun  = `Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`
	profiles   = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	winlogon   = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	ifeo       = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
	ifeoWow    = `SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
	services   = `SYSTEM\CurrentControlSet\Services`
)

// user is someone with a profile on this computer.
type user struct{ sid, name, profile string }

// Collect looks at everything set to start by itself. Read only; what
// cannot be read (not elevated, a user not logged on) is marked unseen.
func Collect() Snapshot {
	var s Snapshot
	users := profileList()
	// the computer's
	for _, k := range []struct{ path, kind string }{{runKey, KindRun}, {runWow, KindRun}, {policyRun, KindRun},
		{runOnceKey, KindRunOnce}, {runOnceWow, KindRunOnce}} {
		runValues(&s, registry.LOCAL_MACHINE, `HKLM\`, k.path, k.kind, user{})
	}
	// each logged-on user's (the core runs as SYSTEM, so HKCU is not theirs)
	loaded := map[string]bool{}
	if names, err := subkeys(registry.USERS, ""); err == nil {
		for _, sid := range names {
			if !strings.HasPrefix(sid, "S-1-5-21-") || strings.HasSuffix(sid, "_Classes") {
				continue
			}
			loaded[sid] = true
			u := users[sid]
			u.sid = sid
			for _, k := range []struct{ path, kind string }{{runKey, KindRun}, {policyRun, KindRun}, {runOnceKey, KindRunOnce}} {
				runValues(&s, registry.USERS, `HKU\`+sid+`\`, sid+`\`+k.path, k.kind, u)
			}
		}
	} else {
		s.Miss(KindRun)
		s.Miss(KindRunOnce)
	}
	for sid := range users {
		if !loaded[sid] {
			s.Miss("hive:" + sid)
		}
	}
	startupFolders(&s, users)
	servicesOf(&s)
	tasks(&s)
	hijacks(&s)
	return s
}

func subkeys(root registry.Key, path string) ([]string, error) {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	return k.ReadSubKeyNames(-1)
}

// profileList are the users with a profile, by SID.
func profileList() map[string]user {
	out := map[string]user{}
	names, err := subkeys(registry.LOCAL_MACHINE, profiles)
	if err != nil {
		return out
	}
	for _, sid := range names {
		if !strings.HasPrefix(sid, "S-1-5-21-") {
			continue
		}
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, profiles+`\`+sid, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		p, _, _ := k.GetStringValue("ProfileImagePath")
		k.Close()
		if p = registryExpand(p); p != "" {
			out[sid] = user{sid: sid, name: filepath.Base(p), profile: p}
		}
	}
	return out
}

func registryExpand(s string) string {
	if v, err := registry.ExpandString(s); err == nil {
		return v
	}
	return s
}

// runValues reads a Run or RunOnce key.
func runValues(s *Snapshot, root registry.Key, label, path, kind string, u user) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		if err != registry.ErrNotExist {
			s.Miss(kind)
		}
		return
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	where := label + strings.TrimPrefix(path, u.sid+`\`)
	for _, n := range names {
		v, _, err := k.GetStringValue(n)
		if err != nil {
			continue
		}
		e := Entry{Kind: kind, Key: kind + ":" + strings.ToLower(where+`\`+n), Name: n, Command: v, Where: where,
			User: u.name, Profile: u.profile}
		if u.sid != "" {
			e.Scope = "hive:" + u.sid
		}
		s.Add(e)
	}
}

// startupFolders reads the Startup folder of all users and of each user.
func startupFolders(s *Snapshot, users map[string]user) {
	dirs := []struct {
		dir string
		u   user
	}{{filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\Startup`), user{}}}
	for _, u := range users {
		dirs = append(dirs, struct {
			dir string
			u   user
		}{filepath.Join(u.profile, `AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`), u})
	}
	for _, d := range dirs {
		es, err := os.ReadDir(d.dir)
		if err != nil {
			if !os.IsNotExist(err) {
				s.Miss(KindStartup)
			}
			continue
		}
		for _, f := range es {
			name := f.Name()
			if f.IsDir() || strings.EqualFold(name, "desktop.ini") {
				continue
			}
			full := filepath.Join(d.dir, name)
			cmd := `"` + full + `"`
			if strings.EqualFold(filepath.Ext(name), ".lnk") {
				if b, err := os.ReadFile(full); err == nil {
					if t, args, err := ParseLnk(b, d.dir); err == nil && t != "" {
						cmd = strings.TrimSpace(`"` + t + `" ` + args)
					}
				}
			}
			s.Add(Entry{Kind: KindStartup, Key: KindStartup + ":" + strings.ToLower(full),
				Name: strings.TrimSuffix(name, filepath.Ext(name)), Command: cmd, Where: full, User: d.u.name, Profile: d.u.profile})
		}
	}
}

// servicesOf reads the services that start by themselves or on demand
// (drivers and disabled ones are left out).
func servicesOf(s *Snapshot) {
	names, err := subkeys(registry.LOCAL_MACHINE, services)
	if err != nil {
		s.Miss(KindService)
		return
	}
	for _, n := range names {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, services+`\`+n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		typ, _, _ := k.GetIntegerValue("Type")
		start, _, err1 := k.GetIntegerValue("Start")
		img, _, _ := k.GetStringValue("ImagePath")
		display, _, _ := k.GetStringValue("DisplayName")
		delayed, _, _ := k.GetIntegerValue("DelayedAutostart")
		account, _, _ := k.GetStringValue("ObjectName")
		dll, _, _ := k.GetStringValue("ServiceDll")
		k.Close()
		if typ&0x30 == 0 || err1 != nil || start > 3 || img == "" {
			continue
		}
		if dll == "" {
			if p, err := registry.OpenKey(registry.LOCAL_MACHINE, services+`\`+n+`\Parameters`, registry.QUERY_VALUE); err == nil {
				dll, _, _ = p.GetStringValue("ServiceDll")
				p.Close()
			}
		}
		st := "manual"
		switch {
		case start <= 2 && delayed == 1:
			st = "delayed"
		case start <= 2:
			st = "auto"
		}
		if display == "" || strings.HasPrefix(display, "@") {
			display = n
		}
		where := `HKLM\` + services + `\` + n
		s.Add(Entry{Kind: KindService, Key: KindService + ":" + strings.ToLower(n), Name: display, Command: img, DLL: dll, Where: where,
			Start: st, RunAs: account})
	}
}

// tasks reads the task files under System32\Tasks.
func tasks(s *Snapshot) {
	root := filepath.Join(os.Getenv("SystemRoot"), `System32\Tasks`)
	failed := false
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			failed = true
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			failed = true
			return nil
		}
		t, err := ParseTask(b)
		if err != nil || t.Command == "" || !t.Enabled {
			return nil
		}
		rel := `\` + strings.TrimPrefix(strings.TrimPrefix(path, root), `\`)
		s.Add(Entry{Kind: KindTask, Key: KindTask + ":" + strings.ToLower(rel), Name: filepath.Base(path), Command: t.Command,
			Where: taskWhere + rel, Start: strings.Join(t.Triggers, triggerSep), Author: t.Author, RunAs: t.RunAs, Hidden: t.Hidden})
		return nil
	})
	if err != nil || failed {
		s.Miss(KindTask)
	}
}

// hijacks reads Winlogon's Shell and Userinit, and IFEO debuggers.
func hijacks(s *Snapshot) {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, winlogon, registry.QUERY_VALUE); err == nil {
		for _, n := range []string{"Shell", "Userinit"} {
			v, _, err := k.GetStringValue(n)
			if err != nil {
				continue
			}
			if extra := NonDefault(n, v); extra != "" {
				s.Add(Entry{Kind: KindWinlogon, Key: KindWinlogon + ":" + strings.ToLower(n), Name: n, Command: extra,
					Where: `HKLM\` + winlogon})
			}
		}
		k.Close()
	} else {
		s.Miss(KindWinlogon)
	}
	for _, path := range []string{ifeo, ifeoWow} {
		names, err := subkeys(registry.LOCAL_MACHINE, path)
		if err != nil {
			if err != registry.ErrNotExist {
				s.Miss(KindIFEO)
			}
			continue
		}
		for _, n := range names {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\`+n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			v, _, err := k.GetStringValue("Debugger")
			k.Close()
			if err != nil || strings.TrimSpace(v) == "" {
				continue
			}
			where := `HKLM\` + path + `\` + n
			s.Add(Entry{Kind: KindIFEO, Key: KindIFEO + ":" + strings.ToLower(where), Name: n, Command: v, Where: where})
		}
	}
}
