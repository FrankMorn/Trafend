package persist

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf16"

	"trafend.local/core/pkg/l10n"
)

// Task is what a scheduled task's XML file says.
type Task struct {
	Author   string
	Command  string // the first Exec action, with its arguments
	Triggers []string
	Hidden   bool
	Enabled  bool
	RunAs    string // the principal's user or group
}

type taskXML struct {
	Reg struct {
		Author string `xml:"Author"`
	} `xml:"RegistrationInfo"`
	Triggers struct {
		Any []struct {
			XMLName xml.Name
			Enabled string `xml:"Enabled"`
		} `xml:",any"`
	} `xml:"Triggers"`
	Settings struct {
		Hidden  string `xml:"Hidden"`
		Enabled string `xml:"Enabled"`
	} `xml:"Settings"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
	Principals struct {
		Principal []struct {
			UserID  string `xml:"UserId"`
			GroupID string `xml:"GroupId"`
		} `xml:"Principal"`
	} `xml:"Principals"`
}

// triggerSep joins a task's triggers in its Start.
const triggerSep = "、" // l10n:keep: kept in the state

// triggerNames are how triggers are said: kept in Chinese in a task's
// Start, said with T where shown.
var triggerNames = map[string]string{
	"LogonTrigger":              l10n.N("登录时"),
	"BootTrigger":               l10n.N("开机时"),
	"TimeTrigger":               l10n.N("定时"),
	"CalendarTrigger":           l10n.N("定时"),
	"IdleTrigger":               l10n.N("空闲时"),
	"EventTrigger":              l10n.N("系统事件时"),
	"RegistrationTrigger":       l10n.N("创建后"),
	"SessionStateChangeTrigger": l10n.N("解锁或连接时"),
}

// ParseTask reads a task file from System32\Tasks (UTF-16 with a BOM,
// usually). A task with no program to run (a COM handler) has no
// Command.
func ParseTask(b []byte) (Task, error) {
	b = utf8Of(b)
	var x taskXML
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // already UTF-8
	if err := d.Decode(&x); err != nil {
		return Task{}, err
	}
	t := Task{
		Author:  strings.TrimSpace(x.Reg.Author),
		Hidden:  strings.EqualFold(strings.TrimSpace(x.Settings.Hidden), "true"),
		Enabled: !strings.EqualFold(strings.TrimSpace(x.Settings.Enabled), "false"),
	}
	if len(x.Actions.Exec) > 0 {
		a := x.Actions.Exec[0]
		c := strings.TrimSpace(a.Command)
		if c != "" && !strings.HasPrefix(c, `"`) && strings.Contains(c, " ") {
			c = `"` + c + `"` // Command is the program alone, spaces and all
		}
		t.Command = strings.TrimSpace(c + " " + strings.TrimSpace(a.Arguments))
	}
	for _, tr := range x.Triggers.Any {
		if strings.EqualFold(strings.TrimSpace(tr.Enabled), "false") {
			continue
		}
		n := triggerNames[tr.XMLName.Local]
		if n != "" && !contains(t.Triggers, n) {
			t.Triggers = append(t.Triggers, n)
		}
	}
	for _, p := range x.Principals.Principal {
		t.RunAs = strings.TrimSpace(p.UserID)
		if t.RunAs == "" {
			t.RunAs = strings.TrimSpace(p.GroupID)
		}
		break
	}
	return t, nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// utf8Of turns UTF-16 text (with a BOM) into UTF-8, dropping a UTF-8 BOM.
func utf8Of(b []byte) []byte {
	var be bool
	switch {
	case len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe:
	case len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff:
		be = true
	default:
		return bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	}
	b = b[2:]
	u := make([]uint16, len(b)/2)
	for i := range u {
		if be {
			u[i] = binary.BigEndian.Uint16(b[2*i:])
		} else {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
	}
	return []byte(string(utf16.Decode(u)))
}

// ParseLnk reads the target and arguments of a shell link (.lnk), as in
// [MS-SHLLINK]: the LinkInfo's local path (Unicode when present), else
// the environment-variable block, else the relative path from where the
// link is (dir).
func ParseLnk(b []byte, dir string) (target, args string, err error) {
	if len(b) < 0x4c || binary.LittleEndian.Uint32(b) != 0x4c {
		return "", "", errors.New("not a shell link")
	}
	flags := binary.LittleEndian.Uint32(b[0x14:])
	const (
		hasIDList   = 1 << 0
		hasLinkInfo = 1 << 1
		hasName     = 1 << 2
		hasRelPath  = 1 << 3
		hasWorkDir  = 1 << 4
		hasArgs     = 1 << 5
		hasIcon     = 1 << 6
		isUnicode   = 1 << 7
	)
	off := 0x4c
	u16 := func(o int) int {
		if o+2 > len(b) {
			return -1
		}
		return int(binary.LittleEndian.Uint16(b[o:]))
	}
	u32 := func(o int) int {
		if o+4 > len(b) || o < 0 {
			return -1
		}
		return int(binary.LittleEndian.Uint32(b[o:]))
	}
	if flags&hasIDList != 0 {
		n := u16(off)
		if n < 0 {
			return "", "", errors.New("short link")
		}
		off += 2 + n
	}
	var ascii, unicode string
	if flags&hasLinkInfo != 0 {
		li := off
		size, hdr, liFlags := u32(li), u32(li+4), u32(li+8)
		if size < 0 || li+size > len(b) {
			return "", "", errors.New("short link")
		}
		if liFlags&1 != 0 { // VolumeIDAndLocalBasePath
			ascii = cstr(b, li+u32(li+16)) + cstr(b, li+u32(li+24))
			if hdr >= 0x24 {
				unicode = wstr(b, li+u32(li+28)) + wstr(b, li+u32(li+32))
			}
		}
		off += size
	}
	var strs [5]string // name, relative path, working dir, arguments, icon
	for i, f := range []uint32{hasName, hasRelPath, hasWorkDir, hasArgs, hasIcon} {
		if flags&f == 0 {
			continue
		}
		n := u16(off)
		if n < 0 {
			return "", "", errors.New("short link")
		}
		off += 2
		if flags&isUnicode != 0 {
			if off+2*n > len(b) {
				return "", "", errors.New("short link")
			}
			u := make([]uint16, n)
			for j := range u {
				u[j] = binary.LittleEndian.Uint16(b[off+2*j:])
			}
			strs[i] = string(utf16.Decode(u))
			off += 2 * n
		} else {
			if off+n > len(b) {
				return "", "", errors.New("short link")
			}
			strs[i] = string(b[off : off+n])
			off += n
		}
	}
	env := ""
	for off+8 <= len(b) { // extra data blocks
		size, sig := u32(off), u32(off+4)
		if size < 8 || off+size > len(b) {
			break
		}
		if sig == 0xa0000001 && size >= 0x314 { // EnvironmentVariableDataBlock
			env = wstr(b, off+8+260)
			if env == "" {
				env = cstr(b, off+8)
			}
		}
		off += size
	}
	switch {
	case unicode != "":
		target = unicode
	case ascii != "" && plain(ascii):
		target = ascii
	case env != "":
		target = env
	case strs[1] != "":
		target = joinWin(dir, strs[1])
	default:
		target = ascii
	}
	return target, strs[3], nil
}

// joinWin joins a folder and a relative Windows path.
func joinWin(dir, rel string) string {
	if dir == "" || strings.Contains(rel, `:`) || strings.HasPrefix(rel, `\\`) {
		return rel
	}
	parts := strings.Split(strings.TrimRight(dir, `\/`), `\`)
	for _, p := range strings.Split(rel, `\`) {
		switch p {
		case "", ".":
		case "..":
			if len(parts) > 1 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, `\`)
}

func plain(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func cstr(b []byte, o int) string {
	if o < 0 || o >= len(b) {
		return ""
	}
	if i := bytes.IndexByte(b[o:], 0); i >= 0 {
		return string(b[o : o+i])
	}
	return ""
}

func wstr(b []byte, o int) string {
	if o < 0 {
		return ""
	}
	var u []uint16
	for ; o+2 <= len(b); o += 2 {
		c := binary.LittleEndian.Uint16(b[o:])
		if c == 0 {
			return string(utf16.Decode(u))
		}
		u = append(u, c)
	}
	return ""
}
