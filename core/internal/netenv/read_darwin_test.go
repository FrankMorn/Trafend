package netenv

import (
	"net/netip"
	"slices"
	"testing"
)

// Samples as macOS 26 prints them (addresses changed).

const netstatSample = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.10.1       UGScg                 en0
127                127.0.0.1          UCS                   lo0
127.0.0.1          127.0.0.1          UH                    lo0
169.254            link#12            UCS                   en0      !
192.168.10         link#12            UCS                   en0      !
192.168.10.1       8:10:86:b:1c:c8    UHLWIir               en0   1199
`

// a VPN holds the primary default route; the Wi-Fi's is scoped
const netstatVPN = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#24            UCSg                utun4
default            192.168.10.1       UGScIg                en0
10.8.0.1           10.8.0.2           UH                  utun4
`

const arpSample = `Neighbor                Linklayer Address Expire(O) Expire(I)          Netif Refs Prbs
192.168.10.1            8:10:86:b:1c:c8   2m55s     2m55s          en0    1
192.168.10.102          (incomplete)      (none)    (none)         en0
192.168.10.103          fe:c4:12:af:f5:cc 2m24s     2m26s          en0    1
192.168.10.107          b8:85:84:ab:77:cd expired   2m59s          en0    1
192.168.10.130          4e:6d:13:83:bf:ca (none)    (none)         en0
192.168.10.137          86:6a:74:ef:fd:a3 expired   expired        en0    1
192.168.20.5            00:11:22:33:44:55 1m        1m             en7    1
224.0.0.251             1:0:5e:0:0:fb     (none)    (none)         en0
239.255.255.250         1:0:5e:7f:ff:fa   (none)    (none)         en0
192.168.10.255          ff:ff:ff:ff:ff:ff (none)    (none)         en0
`

const dnsSample = `DNS configuration

resolver #1
  nameserver[0] : 192.168.10.1
  if_index : 12 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

resolver #3
  domain   : 254.169.in-addr.arpa
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300200

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.10.1
  if_index : 12 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
`

// a VPN's DNS server is the default resolver; the Wi-Fi's own is scoped
const dnsVPN = `DNS configuration

resolver #1
  search domain[0] : corp.example
  nameserver[0] : 10.8.0.1
  if_index : 24 (utun4)
  flags    : Supplemental, Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)

resolver #2
  domain   : local
  options  : mdns

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.10.1
  nameserver[1] : fe80::1%en0
  if_index : 12 (en0)
  flags    : Scoped, Request A records

resolver #2
  nameserver[0] : 10.8.0.1
  if_index : 24 (utun4)
  flags    : Scoped, Request A records
`

const summarySample = `<dictionary> {
  BSSID : <redacted>
  ConnectionID : 107
  IPv4 : <array> {
    0 : <dictionary> {
      Addresses : <array> {
        0 : 192.168.10.130
      }
      DHCP : <dictionary> {
        Packet : op = BOOTREPLY
htype = 1
options:
router (ip_mult): {192.168.10.1}
        State : BOUND
      }
      InterfaceType : Ethernet
    }
  }
  InterfaceType : WiFi
  LinkStatusActive : TRUE
  NetworkID : <redacted>
  SSID : <redacted>
  Security : WPA2_PSK
}
`

const portsSample = `
Hardware Port: Ethernet Adapter (en2)
Device: en2
Ethernet Address: 2a:e9:e8:b1:29:7b

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 36:f1:22:b3:d2:00

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: fc:b2:14:78:bd:66

VLAN Configurations
===================
`

const proxyOff = `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  FTPPassive : 1
  HTTPEnable : 0
  HTTPSEnable : 0
  SOCKSEnable : 0
}
`

const proxyClash = `<dictionary> {
  ExceptionsList : <array> {
    0 : 127.0.0.1
    1 : localhost
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  ProxyAutoConfigEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 7890
  SOCKSProxy : 127.0.0.1
}
`

const proxyMixed = `<dictionary> {
  HTTPEnable : 0
  HTTPPort : 8080
  HTTPProxy : old.example
  HTTPSEnable : 1
  HTTPSPort : 3128
  HTTPSProxy : proxy.corp
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://wpad.corp/proxy.pac
  SOCKSEnable : 1
  SOCKSPort : 1080
  SOCKSProxy : 10.0.0.9
}
`

func TestParseDefaultRoute(t *testing.T) {
	for _, c := range []struct{ out, iface, gw string }{
		{netstatSample, "en0", "192.168.10.1"},
		{netstatVPN, "en0", "192.168.10.1"},
		{"Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\n127 127.0.0.1 UCS lo0\n", "", "invalid IP"},
		{"default link#24 UCSg utun4\n", "", "invalid IP"},
	} {
		iface, gw := parseDefaultRoute(c.out)
		if iface != c.iface || gw.String() != c.gw {
			t.Errorf("got %q %v, want %q %s", iface, gw, c.iface, c.gw)
		}
	}
}

func TestParseARP(t *testing.T) {
	ns := parseARP(arpSample, "en0", netip.MustParseAddr("192.168.10.130"))
	want := []Neighbor{
		{IP: netip.MustParseAddr("192.168.10.1"), MAC: "08:10:86:0b:1c:c8", Reachable: true},
		{IP: netip.MustParseAddr("192.168.10.103"), MAC: "fe:c4:12:af:f5:cc", Reachable: true},
		{IP: netip.MustParseAddr("192.168.10.107"), MAC: "b8:85:84:ab:77:cd"},
		{IP: netip.MustParseAddr("192.168.10.137"), MAC: "86:6a:74:ef:fd:a3"},
	}
	if !slices.Equal(ns, want) {
		t.Fatalf("got %+v", ns)
	}
	for _, s := range []string{"", "1:2:3", "zz:0:0:0:0:1", "(incomplete)", "1:0:5e:0:0:fb", "0:0:0:0:0:0"} {
		if parseMAC(s) != "" {
			t.Errorf("parseMAC(%q) = %q", s, parseMAC(s))
		}
	}
}

func TestParseDNS(t *testing.T) {
	ip := func(ss ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range ss {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	for _, c := range []struct {
		out, iface string
		want       []netip.Addr
	}{
		{dnsSample, "en0", ip("192.168.10.1")},
		{dnsVPN, "en0", ip("192.168.10.1", "fe80::1")},
		{dnsSample, "en7", nil},
		{"DNS configuration\n\nresolver #1\n  nameserver[0] : 1.1.1.1\n  flags    : Request A records\n", "en0", ip("1.1.1.1")},
	} {
		if got := parseDNS(c.out, c.iface); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.iface, got, c.want)
		}
	}
}

func TestParseSummary(t *testing.T) {
	if wifi, ssid := parseSummary(summarySample); !wifi || ssid != "" {
		t.Fatalf("redacted: %v %q", wifi, ssid)
	}
	if wifi, ssid := parseSummary("<dictionary> {\n  InterfaceType : WiFi\n  SSID : Home Net 5G\n}\n"); !wifi || ssid != "Home Net 5G" {
		t.Fatalf("named: %v %q", wifi, ssid)
	}
	if wifi, _ := parseSummary("<dictionary> {\n  InterfaceType : Ethernet\n}\n"); wifi {
		t.Fatal("ethernet as Wi-Fi")
	}
}

func TestParseHardwarePorts(t *testing.T) {
	m := parseHardwarePorts(portsSample)
	if m["en0"] != "Wi-Fi" || m["en2"] != "Ethernet Adapter (en2)" || m["bridge0"] != "Thunderbolt Bridge" || len(m) != 3 {
		t.Fatalf("%v", m)
	}
}

func TestParseProxy(t *testing.T) {
	if p := parseProxy(proxyOff); p != (Proxy{}) {
		t.Fatalf("off: %+v", p)
	}
	p := parseProxy(proxyClash)
	if p != (Proxy{Server: "127.0.0.1:7890"}) {
		t.Fatalf("clash: %+v", p)
	}
	if ts := p.Targets(); len(ts) != 1 || !ts[0].Local || ts[0].Port != 7890 {
		t.Fatalf("clash targets: %+v", ts)
	}
	p = parseProxy(proxyMixed)
	if p.Server != "https=proxy.corp:3128;socks=10.0.0.9:1080" || p.PAC != "http://wpad.corp/proxy.pac" {
		t.Fatalf("mixed: %+v", p)
	}
	ts := p.Targets()
	if len(ts) != 2 || ts[0].Host != "proxy.corp" || ts[0].Port != 3128 || !ts[0].Private || !ts[1].PAC || ts[1].Host != "wpad.corp" {
		t.Fatalf("mixed targets: %+v", ts)
	}
}
