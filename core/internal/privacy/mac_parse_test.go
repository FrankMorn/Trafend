package privacy

import (
	"strings"
	"testing"
)

func TestPlistInfo(t *testing.T) {
	p := plistInfo([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.teamviewer.service</string>
	<key>KeepAlive</key>
	<true/>
	<key>EnvironmentVariables</key>
	<dict><key>Label</key><string>nested, not this</string></dict>
	<key>ProgramArguments</key>
	<array>
		<string>/Applications/TeamViewer.app/Contents/Resources/TeamViewer_Service</string>
		<string>-d</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>`))
	if p["Label"] != "com.teamviewer.service" || launchdProgram(p) != "/Applications/TeamViewer.app/Contents/Resources/TeamViewer_Service" {
		t.Fatalf("%v", p)
	}
	if plistInfo([]byte("bplist00\x01\x02")) != nil {
		t.Fatal("a binary plist read as XML")
	}
}

func TestParseMacTools(t *testing.T) {
	hooks := parseSysexts("2 extension(s)\n--- com.apple.system_extension.endpoint_security\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"*\t*\tX9E956P446\tcom.crowdstrike.falcon.Agent (7.10/18110.01)\tFalcon Sensor\t[activated enabled]\n" +
		"\t\tX9E956P446\tcom.crowdstrike.falcon.Agent (7.09/18000.01)\tFalcon Sensor\t[terminated waiting to uninstall on reboot]\n" +
		"--- com.apple.system_extension.driver_extension\n" +
		"*\t*\tABCDE12345\tcom.example.usbdriver (1.0/1)\tUSB Driver\t[activated enabled]\n" +
		"--- com.apple.system_extension.network_extension\n" +
		"*\t*\tQWERTY1234\tcom.trafend.app.extension (1.0/1)\tTrafendExtension\t[activated enabled]\n")
	if len(hooks) != 2 || hooks[0] != (Hook{Kind: "es", Name: "com.crowdstrike.falcon.Agent", Display: "Falcon Sensor", Team: "X9E956P446"}) || hooks[1].Kind != "ne" {
		t.Fatalf("%+v", hooks)
	}
	kexts := parseKexts("Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n" +
		"  183    0 0xffffff7f84a5d000 0x5000     0x5000     com.apple.driver.AppleUSB (1.0) 2A3B <8 6 5>\n" +
		"  190    0 0xffffff7f84a6d000 0x9000     0x9000     com.paloaltonetworks.kext.pangpd (6.1) 9F1C <8 6>\n")
	if len(kexts) != 1 || kexts[0].Name != "com.paloaltonetworks.kext.pangpd" {
		t.Fatalf("%+v", kexts)
	}
	if m := parseEnrollment("Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)\nMDM server: https://acme.jamfcloud.com/mdm/ServerURL\n"); !strings.HasPrefix(m, "acme.jamfcloud.com") || !strings.Contains(m, "自动设备注册") {
		t.Fatal(m)
	}
	if m := parseEnrollment("Enrolled via DEP: No\nMDM enrollment: No\n"); m != "" {
		t.Fatal(m)
	}
	if d := parseADDomain("Active Directory Forest          = corp.example.com\nActive Directory Domain          = corp.example.com\n"); d != "corp.example.com" {
		t.Fatal(d)
	}
	if s := parseCodesign("Executable=/Applications/TeamViewer.app/Contents/MacOS/TeamViewer\nIdentifier=com.teamviewer.TeamViewer\n" +
		"Authority=Developer ID Application: TeamViewer Germany GmbH (H7UGFBUGV6)\nAuthority=Developer ID Certification Authority\nTeamIdentifier=H7UGFBUGV6\n"); s != "Developer ID Application: TeamViewer Germany GmbH (H7UGFBUGV6)" {
		t.Fatal(s)
	}
	if !appleSystem("/usr/libexec/trustd") || appleSystem("/usr/local/bin/x") || appleSystem("/Applications/TeamViewer.app/Contents/MacOS/TeamViewer") {
		t.Fatal("appleSystem")
	}
}

// TestMacFindings: on macOS, launchd jobs and system extensions are
// matched like Windows services and drivers, by bundle ID or team ID;
// Apple's and Trafend's own are left out.
func TestMacFindings(t *testing.T) {
	onMac = true
	defer func() { onMac = false }()
	r := Check(t.Context(), Inputs{System: System{
		Items: []Item{{Name: "com.teamviewer.service", Path: "/Applications/TeamViewer.app/Contents/Resources/TeamViewer_Service", Service: true, Running: true}},
		Kernel: []Hook{
			{Kind: "es", Name: "com.crowdstrike.falcon.Agent", Display: "Falcon Sensor", Team: "X9E956P446"},
			{Kind: "ne", Name: "com.apple.something", Display: "Apple"},
			{Kind: "ne", Name: "com.trafend.app.extension", Display: "TrafendExtension"},
			{Kind: "ne", Name: "com.example.vpn.tunnel", Display: "Example VPN"},
			{Kind: "kext", Name: "com.example.oddmon", Display: "OddMon"},
		},
		Managed: Managed{MDM: "acme.jamfcloud.com"},
	}})
	got := map[string]string{}
	for _, f := range r.Findings {
		got[f.ID] = f.Advice + " " + strings.Join(f.Evidence, "; ")
	}
	if _, ok := got["sw:TeamViewer"]; !ok {
		t.Errorf("TeamViewer not found: %v", got)
	}
	if !strings.Contains(got["sw:CrowdStrike Falcon"], "系统扩展「Falcon Sensor」") {
		t.Errorf("Falcon: %q", got["sw:CrowdStrike Falcon"])
	}
	// a network extension (a VPN) is told about, not warned about
	if n := got["sysext-net"]; !strings.Contains(n, "Example VPN") || strings.Contains(n, "Apple") || strings.Contains(n, "Trafend") || !strings.Contains(n, "登录项与扩展") {
		t.Errorf("network extensions: %q", n)
	}
	if k := got["kernel"]; !strings.Contains(k, "OddMon") || strings.Contains(k, "Example VPN") || !strings.Contains(k, "登录项与扩展") {
		t.Errorf("unknown extensions: %q", k)
	}
	for _, f := range r.Findings {
		if f.ID == "kernel" && (f.Kind != "系统扩展" || strings.Contains(f.Title, "内核")) {
			t.Errorf("Windows wording on a Mac: %+v", f)
		}
	}
	if !strings.Contains(got["mdm"], "系统设置 → 通用 → 设备管理") {
		t.Errorf("mdm advice: %q", got["mdm"])
	}
}
