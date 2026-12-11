package privacy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/x509roots/fallback/bundle"
)

// public is the roots browsers trust everywhere (Mozilla's), by public
// key: a chain ending anywhere else was signed by someone who put their
// own certificate on this computer or network.
// publicPool is the same roots for verifying a chain.
var publicPool = sync.OnceValue(func() *x509.CertPool {
	p := x509.NewCertPool()
	for r := range bundle.Roots() {
		if c, err := x509.ParseCertificate(r.Certificate); err == nil {
			p.AddCertWithConstraint(c, r.Constraint)
		}
	}
	return p
})

var public = sync.OnceValue(func() map[[32]byte]bool {
	m := map[[32]byte]bool{}
	for r := range bundle.Roots() {
		if c, err := x509.ParseCertificate(r.Certificate); err == nil {
			m[sha256.Sum256(c.RawSubjectPublicKeyInfo)] = true
		}
	}
	return m
})

func isPublic(c *x509.Certificate) bool { return public()[sha256.Sum256(c.RawSubjectPublicKeyInfo)] }

// probeHosts are well-known sites, abroad and in mainland China: any one
// reachable is enough.
var probeHosts = []string{"www.microsoft.com", "www.apple.com", "www.baidu.com", "www.qq.com", "www.cloudflare.com", "www.wikipedia.org"}

// Probe is what connecting to one site showed.
type Probe struct {
	Host   string
	Issuer string // the root the chain ends at
	Public bool   // that root is a public one
	Err    string
}

// ProbeHTTPS connects to well-known sites as an app would, through this
// network, and looks at who signed what came back.
func ProbeHTTPS(ctx context.Context) []Probe {
	var mu sync.Mutex
	var out []Probe
	var wg sync.WaitGroup
	for _, h := range probeHosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := probe(ctx, h)
			mu.Lock()
			out = append(out, p)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func probe(ctx context.Context, host string) Probe {
	p := Probe{Host: host}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{ServerName: host, InsecureSkipVerify: true}}
	conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		p.Err = err.Error()
		return p
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		p.Err = "no certificate"
		return p
	}
	// verify as the system does: its roots, any local additions included
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	// a chain to a public root, as browsers build it, settles it; Windows
	// may build a different path (to an old cross-signed root) for the
	// same certificate
	if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter, Roots: publicPool()}); err == nil {
		p.Public = true
		p.Issuer = name(certs[len(certs)-1].Issuer)
		return p
	}
	chains, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	if err != nil || len(chains) == 0 {
		// not trusted by the system either: whoever answered is not the site
		p.Issuer = name(certs[len(certs)-1].Issuer)
		return p
	}
	for _, chain := range chains {
		root := chain[len(chain)-1]
		p.Issuer = name(root.Subject)
		if isPublic(root) || wellKnownCA(root) {
			p.Public = true
			return p
		}
	}
	return p
}

// name is a certificate name as people read it: its common name.
func name(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	if len(n.Organization) > 0 {
		return n.Organization[0]
	}
	return n.String()
}

// ExtraRoots are trusted roots that are not public ones, leaving out
// Microsoft's own and expired ones.
func ExtraRoots(roots []*x509.Certificate) []*x509.Certificate {
	now := time.Now()
	var out []*x509.Certificate
	seen := map[[32]byte]bool{}
	for _, c := range roots {
		k := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		if seen[k] || isPublic(c) || now.After(c.NotAfter) {
			continue
		}
		seen[k] = true
		// one that cannot issue certificates cannot decrypt HTTPS
		if (c.BasicConstraintsValid && !c.IsCA) || wellKnownCA(c) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// pluginRoot says whether a certificate name is a website plugin's.
func pluginRoot(s string) bool {
	l := strings.ToLower(s)
	for _, m := range pc().PluginRoots {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}

// interceptor says whether a certificate name belongs to an HTTPS
// inspection product, and whether that is an antivirus's.
func interceptor(s string) (bool, bool) {
	l := strings.ToLower(s)
	for _, m := range pc().AVInterceptors {
		if strings.Contains(l, m) {
			return true, true
		}
	}
	for _, m := range pc().Interceptors {
		if strings.Contains(l, m) {
			return true, false
		}
	}
	return false, false
}

// wellKnownCA: roots of public certificate authorities that Windows still
// trusts after Mozilla dropped them, and roots for code signing and time
// stamps. Nothing to tell the user about.
func wellKnownCA(c *x509.Certificate) bool {
	n := strings.ToLower(c.Subject.String()) // the issuer could be anyone's claim
	for _, w := range []string{"microsoft", "time stamping", "timestamping", "code signing", "digicert", "verisign", "symantec", "geotrust",
		"thawte", "globalsign", "sectigo", "comodo", "usertrust", "addtrust", "entrust", "go daddy", "godaddy", "starfield", "baltimore",
		"cybertrust", "quovadis", "identrust", "isrg", "let's encrypt", "amazon", "google trust", "apple", "certum", "ssl.com", "actalis",
		"buypass", "secom", "hongkong post", "microsec", "t-telesec", "d-trust", "swisssign", "harica", "certigna", "netlock", "izenpe",
		"cfca", "wosign", "gdca", "trustasia", "vrk", "e-tugra", "network solutions", "affirmtrust", "trustwave", "secureTrust", "xramp",
		"equifax", "class 3 public primary", "dst root"} {
		if strings.Contains(n, strings.ToLower(w)) {
			return true
		}
	}
	return false
}
