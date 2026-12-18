package exposure

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// Reading the router over UPnP: find it with one SSDP search on the local
// network, read its description, then ask its WAN connection service for
// the external address and each port mapping in turn. Read only: nothing
// is ever added or deleted.

const (
	ssdpAddr    = "239.255.255.250:1900"
	maxMappings = 256
	maxBody     = 1 << 20
)

// searchTargets: an Internet Gateway Device (UPnP 1 and 2) or its WAN
// connection service, which some routers answer to only.
var searchTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	"urn:schemas-upnp-org:service:WANIPConnection:1",
}

// Router reads the router's port mappings: those to one of local (this
// computer's addresses) in full, the others counted. wait is how long to
// listen for the router to answer the search.
func Router(ctx context.Context, local []netip.Addr, wait time.Duration) apitypes.RouterInfo {
	info := apitypes.RouterInfo{At: time.Now()}
	if !onLAN(local) {
		info.State = "offline"
		return info
	}
	locs, err := search(ctx, wait)
	if err != nil {
		info.State, info.Error = "error", err.Error()
		return info
	}
	if len(locs) == 0 {
		info.State = "noupnp"
		return info
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	var last error
	for _, loc := range locs {
		r, err := readRouter(ctx, client, loc, local)
		if err == nil {
			r.At = info.At
			return r
		}
		last = err
	}
	info.State, info.Error = "error", last.Error()
	return info
}

// onLAN reports an address on a local network (a router could be there).
func onLAN(local []netip.Addr) bool {
	for _, a := range local {
		if a.Is4() && (a.IsPrivate() || a.IsLinkLocalUnicast()) || a.Is6() && a.IsPrivate() {
			return true
		}
	}
	return false
}

// search sends the SSDP search and gathers the description URLs of the
// devices that answer within wait.
func search(ctx context.Context, wait time.Duration) ([]string, error) {
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	dst, err := net.ResolveUDPAddr("udp4", ssdpAddr)
	if err != nil {
		return nil, err
	}
	for _, st := range searchTargets {
		msg := "M-SEARCH * HTTP/1.1\r\nHOST: " + ssdpAddr + "\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n"
		if _, err := conn.WriteTo([]byte(msg), dst); err != nil {
			return nil, err
		}
	}
	deadline := time.Now().Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	conn.SetReadDeadline(deadline)
	var out []string
	buf := make([]byte, 4096)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			break // the deadline
		}
		if loc := ssdpLocation(buf[:n]); loc != "" && !slices.Contains(out, loc) {
			out = append(out, loc)
		}
	}
	return out, nil
}

// ssdpLocation is the description URL in an answer to the search, when
// it comes from a gateway on the local network.
func ssdpLocation(b []byte) string {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return ""
	}
	resp.Body.Close()
	st := resp.Header.Get("ST")
	if resp.StatusCode != 200 || !strings.Contains(st, "InternetGatewayDevice") && !strings.Contains(st, "WANIPConnection") {
		return ""
	}
	loc := resp.Header.Get("LOCATION")
	if !localURL(loc) {
		return ""
	}
	return loc
}

// localURL reports a plain http URL on the local network: the router is
// never followed elsewhere.
func localURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" {
		return false
	}
	a, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback()
}

// wanService is a WAN connection service of the router: where to send
// SOAP requests and what to call the service.
type wanService struct {
	typ     string
	control string
}

type xmlDevice struct {
	FriendlyName string `xml:"friendlyName"`
	Manufacturer string `xml:"manufacturer"`
	ModelName    string `xml:"modelName"`
	Services     []struct {
		ServiceType string `xml:"serviceType"`
		ControlURL  string `xml:"controlURL"`
	} `xml:"serviceList>service"`
	Devices []xmlDevice `xml:"deviceList>device"`
}

// parseDescription reads a device description: the router's name and its
// WAN connection services, control URLs made absolute against loc (or
// URLBase) and kept on loc's host.
func parseDescription(b []byte, loc string) (name string, svcs []wanService, err error) {
	var root struct {
		URLBase string    `xml:"URLBase"`
		Device  xmlDevice `xml:"device"`
	}
	if err := xml.Unmarshal(b, &root); err != nil {
		return "", nil, fmt.Errorf("description: %w", err)
	}
	base, err := url.Parse(loc)
	if err != nil {
		return "", nil, err
	}
	if root.URLBase != "" {
		if u, err := base.Parse(strings.TrimSpace(root.URLBase)); err == nil {
			base = u
		}
	}
	d := root.Device
	name = strings.TrimSpace(d.FriendlyName)
	if name == "" {
		name = strings.TrimSpace(d.Manufacturer + " " + d.ModelName)
	}
	host := hostOf(loc)
	var walk func(d xmlDevice)
	walk = func(d xmlDevice) {
		for _, s := range d.Services {
			t := strings.TrimSpace(s.ServiceType)
			if !strings.Contains(t, ":WANIPConnection:") && !strings.Contains(t, ":WANPPPConnection:") {
				continue
			}
			u, err := base.Parse(strings.TrimSpace(s.ControlURL))
			if err != nil || u.Scheme != "http" || u.Hostname() != host {
				continue
			}
			svcs = append(svcs, wanService{typ: t, control: u.String()})
		}
		for _, c := range d.Devices {
			walk(c)
		}
	}
	walk(d)
	return name, svcs, nil
}

func hostOf(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// readRouter reads one router's description, external address and
// mappings.
func readRouter(ctx context.Context, client *http.Client, loc string, local []netip.Addr) (apitypes.RouterInfo, error) {
	info := apitypes.RouterInfo{State: "upnp"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
	if err != nil {
		return info, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return info, err
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	resp.Body.Close()
	if err != nil {
		return info, err
	}
	if resp.StatusCode != 200 {
		return info, fmt.Errorf("description: HTTP %d", resp.StatusCode)
	}
	name, svcs, err := parseDescription(b, loc)
	if err != nil {
		return info, err
	}
	if len(svcs) == 0 {
		return info, errors.New("no WAN connection service")
	}
	info.Name = name
	mine := map[netip.Addr]bool{}
	for _, a := range local {
		mine[a.Unmap()] = true
	}
	total := 0
	for _, s := range svcs {
		if info.ExternalIP == "" {
			if r, err := soap(ctx, client, s, "GetExternalIPAddress", nil); err == nil {
				if a, err := netip.ParseAddr(strings.TrimSpace(r["NewExternalIPAddress"])); err == nil && !a.IsUnspecified() {
					info.ExternalIP = a.String()
				}
			}
		}
		for i := 0; total < maxMappings && ctx.Err() == nil; i++ {
			r, err := soap(ctx, client, s, "GetGenericPortMappingEntry", [][2]string{{"NewPortMappingIndex", strconv.Itoa(i)}})
			if err != nil {
				break // past the last one (713), or none at all
			}
			total++
			m, ok := mapping(r)
			if !ok {
				continue
			}
			if a, err := netip.ParseAddr(m.Client); err == nil && mine[a.Unmap()] {
				info.Mappings = append(info.Mappings, m)
			} else {
				info.Others++
			}
		}
	}
	return info, nil
}

// mapping reads a GetGenericPortMappingEntry answer.
func mapping(r map[string]string) (apitypes.PortMapping, bool) {
	get := func(k string) string { return strings.TrimSpace(r[k]) }
	ext, err1 := strconv.Atoi(get("NewExternalPort"))
	in, err2 := strconv.Atoi(get("NewInternalPort"))
	if err1 != nil || err2 != nil || in <= 0 || in > 65535 || ext < 0 || ext > 65535 {
		return apitypes.PortMapping{}, false
	}
	m := apitypes.PortMapping{Protocol: strings.ToLower(get("NewProtocol")), ExternalPort: ext, InternalPort: in,
		Client: get("NewInternalClient"), RemoteHost: get("NewRemoteHost"), Description: get("NewPortMappingDescription")}
	if m.Protocol != "tcp" && m.Protocol != "udp" {
		return apitypes.PortMapping{}, false
	}
	switch strings.ToLower(get("NewEnabled")) {
	case "1", "true", "yes":
		m.Enabled = true
	}
	m.Lease, _ = strconv.Atoi(get("NewLeaseDuration"))
	return m, true
}

// soapFault is a UPnP error answer (713: no mapping at that index).
type soapFault struct {
	code int
	desc string
}

func (f soapFault) Error() string { return fmt.Sprintf("UPnP error %d %s", f.code, f.desc) }

// soap calls an action of a service and returns the answer's arguments.
func soap(ctx context.Context, client *http.Client, s wanService, action string, args [][2]string) (map[string]string, error) {
	var a strings.Builder
	for _, kv := range args {
		a.WriteString("<" + kv[0] + ">")
		xml.EscapeText(&a, []byte(kv[1]))
		a.WriteString("</" + kv[0] + ">")
	}
	body := `<?xml version="1.0"?>` +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
		`<s:Body><u:` + action + ` xmlns:u="` + s.typ + `">` + a.String() + `</u:` + action + `></s:Body></s:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.control, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+s.typ+"#"+action+`"`)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	r, err := parseSOAP(b)
	if err == nil && resp.StatusCode != 200 {
		err = fmt.Errorf("%s: HTTP %d", action, resp.StatusCode)
	}
	return r, err
}

// node is any XML element, for answers whose namespaces vary by router.
type node struct {
	XMLName xml.Name
	Text    string `xml:",chardata"`
	Nodes   []node `xml:",any"`
}

func (n node) find(local string) *node {
	if n.XMLName.Local == local {
		return &n
	}
	for _, c := range n.Nodes {
		if f := c.find(local); f != nil {
			return f
		}
	}
	return nil
}

// parseSOAP reads a SOAP answer: the arguments of the action's response
// by name, or the UPnP error it carries.
func parseSOAP(b []byte) (map[string]string, error) {
	var env node
	if err := xml.Unmarshal(b, &env); err != nil {
		return nil, fmt.Errorf("soap: %w", err)
	}
	body := env.find("Body")
	if body == nil || len(body.Nodes) == 0 {
		return nil, errors.New("soap: no body")
	}
	r := body.Nodes[0]
	if r.XMLName.Local == "Fault" {
		f := soapFault{code: -1}
		if c := r.find("errorCode"); c != nil {
			f.code, _ = strconv.Atoi(strings.TrimSpace(c.Text))
		}
		if d := r.find("errorDescription"); d != nil {
			f.desc = strings.TrimSpace(d.Text)
		}
		return nil, f
	}
	out := map[string]string{}
	for _, c := range r.Nodes {
		out[c.XMLName.Local] = c.Text
	}
	return out, nil
}
