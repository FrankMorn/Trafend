package service

// The DNS rule: a Name Resolution Policy Table (NRPT) entry that sends
// every name Windows resolves (".") to the core's DNS server, so block
// lists apply without a driver. It is a local rule in the registry, where
// the DNS client (Dnscache) reads it. While the service runs the rule is
// there; it goes when the service stops, is uninstalled, fails to start,
// or starts again after a crash. Without it Windows resolves as usual.

import (
	"fmt"
	"net"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"trafend.local/core/pkg/l10n"
)

const (
	nrptKey  = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptRule = `{6B1F2C3A-51D4-4E0B-9A7E-2D11843C5F53}` // Trafend's
	// gpNRPT holds rules from Group Policy: when it has any, Windows
	// ignores local ones.
	gpNRPT = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`

	// DNSAddr is where the service's DNS server listens: a loopback
	// address of its own, so a DNS server already on 127.0.0.1:53 is no
	// obstacle.
	DNSAddr = "127.0.0.53:53"
	dnsIP   = "127.0.0.53"

	nrptGenericServers = 0x8 // NRPT_CONFIG_OPTIONS_GENERIC_DNS_SERVERS
)

var procFlushCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// ErrGroupPolicyNRPT: Group Policy sets name resolution rules here, and
// Windows then ignores Trafend's.
var ErrGroupPolicyNRPT error = msgError(l10n.N("组策略设置了域名解析规则，Trafend 的规则不会生效"))

// msgError is an error whose message is a Chinese text, said in the
// language in use when the error is read (the error is made before the
// language is known).
type msgError string

func (e msgError) Error() string { return l10n.T(string(e)) }

// dnsAddrFree reports whether the DNS server's address can be bound.
func dnsAddrFree() bool {
	pc, err := net.ListenPacket("udp", DNSAddr)
	if err != nil {
		return false
	}
	pc.Close()
	return true
}

// setDNSRule adds the rule sending every name to the DNS server at ip.
func setDNSRule(ip string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptKey+`\`+nrptRule, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf(l10n.T("域名解析规则：%w"), err)
	}
	defer k.Close()
	for _, set := range []func() error{
		func() error { return k.SetDWordValue("Version", 2) },
		func() error { return k.SetStringsValue("Name", []string{"."}) },
		func() error { return k.SetStringValue("GenericDNSServers", ip) },
		func() error { return k.SetDWordValue("ConfigOptions", nrptGenericServers) },
		func() error { return k.SetStringValue("IPSECCARestriction", "") },
		func() error { return k.SetStringValue("Comment", "Trafend: 拦截广告、跟踪和恶意网站") }, // l10n:keep: a note in the registry, not shown in the UI
	} {
		if err := set(); err != nil {
			k.Close()
			clearDNSRule()
			return fmt.Errorf(l10n.T("域名解析规则：%w"), err)
		}
	}
	procFlushCache.Call()
	if groupPolicyNRPT() {
		return ErrGroupPolicyNRPT
	}
	return nil
}

// clearDNSRule removes the rule, if there.
func clearDNSRule() {
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, nrptKey+`\`+nrptRule); err == nil {
		procFlushCache.Call()
	}
}

func groupPolicyNRPT() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, gpNRPT, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(1)
	return len(names) > 0
}
