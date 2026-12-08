package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/go-ldap/ldap/v3"
	"github.com/jfjallid/gokrb5/v9/client"
	"github.com/jfjallid/gokrb5/v9/config"
	"github.com/jfjallid/gokrb5/v9/credentials"
	"github.com/vflame6/sharefinder/logger"
	"math"
	"net"
	"os"
	"strings"
	"time"
)

// isLDAPReferral reports whether err is an LDAP referral response (result code 10),
// which AD returns for searches against a non-local domain partition over 389/636.
func isLDAPReferral(err error) bool {
	var le *ldap.Error
	if errors.As(err, &le) {
		return le.ResultCode == ldap.LDAPResultReferral
	}
	return false
}

type LDAPConnection struct {
	connection *ldap.Conn
	gssClient  *gssapiClient
}

type DomainPartition struct {
	Name   string
	BaseDN string
}

func GetBaseDN(domain string) string {
	result := "dc="
	dns := strings.Split(domain, ".")
	result += strings.Join(dns, ",dc=")
	return result
}

// LDAPOptions describes one LDAP connection to a domain controller.
type LDAPOptions struct {
	Host       net.IP
	Username   string
	Password   string
	Hash       string
	Domain     string
	DCHostname string
	Kerberos   bool
	UseGC      bool // Global Catalog ports 3269/3268 instead of 636/389
	Dialer     *Dialer
	// AESKey is the Kerberos AES key of the user (--aes-key)
	AESKey []byte
}

// ldapTransport is how the LDAP connection is protected.
type ldapTransport int

const (
	transportLDAPS ldapTransport = iota
	transportStartTLS
	transportPlain
)

// bindMethod is how sharefinder authenticates to LDAP.
type bindMethod int

const (
	bindGSSAPI bindMethod = iota + 1
	bindNTLMHash
	bindNTLMPassword
	bindSimple
)

// chooseBind picks the first bind for the credentials and transport. Kerberos
// never falls back to another method. Over plain LDAP a password goes into an
// NTLM bind first, which does not send it; bindLDAP follows it with a simple
// bind when the server refuses NTLM.
func chooseBind(o LDAPOptions, t ldapTransport) bindMethod {
	switch {
	case o.Kerberos:
		return bindGSSAPI
	case o.Hash != "":
		return bindNTLMHash
	case t == transportPlain:
		return bindNTLMPassword
	default:
		return bindSimple
	}
}

// adRejectionData are the reasons Active Directory gives, in the data field
// of an invalid-credentials bind error, for refusing the account itself: an
// unknown user, a wrong or expired password, a disabled, expired or locked
// account. Another bind with the same credentials fails the same way, and a
// wrong password counts towards the lockout threshold a second time.
var adRejectionData = []string{"525", "52e", "532", "533", "701", "773", "775"}

// ldapCredentialsRejected reports whether a bind failed because of the
// credentials, not because of the bind method.
func ldapCredentialsRejected(err error) bool {
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		return false
	}
	msg := err.Error()
	for _, data := range adRejectionData {
		if strings.Contains(msg, "data "+data+",") {
			return true
		}
	}
	return false
}

// ldapWantsProtection reports a bind the server refused because the
// connection is neither signed nor encrypted. It refuses a simple bind for
// the same reason, after the password has gone out in clear text.
func ldapWantsProtection(err error) bool {
	return ldap.IsErrorWithCode(err, ldap.LDAPResultStrongAuthRequired) || ldap.IsErrorWithCode(err, ldap.LDAPResultConfidentialityRequired)
}

// ldapBinder is the part of *ldap.Conn that binds.
type ldapBinder interface {
	GSSAPIBind(client ldap.GSSAPIClient, servicePrincipal, authzid string) error
	NTLMBindWithHash(domain, username, hash string) error
	NTLMBind(domain, username, password string) error
	Bind(username, password string) error
}

// bindLDAP performs the bind chooseBind selects. Without TLS, a password the
// server does not take in an NTLM bind (NTLM is restricted, or the account
// may not use it) is sent in a simple bind, in clear text: finding the
// computers comes before keeping the password off the wire.
func bindLDAP(b ldapBinder, o LDAPOptions, t ldapTransport, gss ldap.GSSAPIClient) error {
	// simple bind with UPN (user@domain)
	simpleBind := func() error {
		if err := b.Bind(o.Username+"@"+o.Domain, o.Password); err != nil {
			return fmt.Errorf("simple bind failed: %w", err)
		}
		return nil
	}
	switch chooseBind(o, t) {
	case bindGSSAPI:
		// SPN must be host-based ldap/<fqdn>
		spn := "ldap/" + strings.ToLower(o.DCHostname)
		if err := b.GSSAPIBind(gss, spn, ""); err != nil {
			return fmt.Errorf("kerberos LDAP bind failed: %w", err)
		}
	case bindNTLMHash:
		if err := b.NTLMBindWithHash(o.Domain, o.Username, o.Hash); err != nil {
			return fmt.Errorf("NTLM bind failed: %w", err)
		}
	case bindNTLMPassword:
		err := b.NTLMBind(o.Domain, o.Username, o.Password)
		if err == nil {
			return nil
		}
		if ldapCredentialsRejected(err) || ldapWantsProtection(err) {
			return fmt.Errorf("NTLM bind failed: %w", err)
		}
		logger.Warnf("NTLM bind over plain LDAP failed on %s (%v); trying a simple bind, which sends the password in clear text", o.Host, err)
		return simpleBind()
	default:
		return simpleBind()
	}
	return nil
}

// NewLDAPConnection connects to the domain controller over LDAPS, else LDAP
// with StartTLS, else plain LDAP, and binds with the credentials in o.
func NewLDAPConnection(ctx context.Context, o LDAPOptions) (*LDAPConnection, error) {
	l, transport, err := dialLDAP(ctx, o)
	if err != nil {
		return nil, err
	}
	conn := &LDAPConnection{connection: l}

	var gss ldap.GSSAPIClient
	if o.Kerberos {
		gc, err := newGSSAPIClient(o)
		if err != nil {
			_ = l.Close()
			return nil, err
		}
		conn.gssClient = gc
		gss = gc
	}
	if err := bindLDAP(l, o, transport, gss); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// dialLDAP opens the best protected LDAP connection the server offers.
func dialLDAP(ctx context.Context, o LDAPOptions) (*ldap.Conn, ldapTransport, error) {
	// GC ports (3268/3269) avoid LDAP referrals for cross-domain searches; required by --forest.
	ldapsAddr, ldapAddr := net.JoinHostPort(o.Host.String(), "636"), net.JoinHostPort(o.Host.String(), "389")
	if o.UseGC {
		ldapsAddr, ldapAddr = net.JoinHostPort(o.Host.String(), "3269"), net.JoinHostPort(o.Host.String(), "3268")
	}
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
	}
	ioTimeout := o.Dialer.IOTimeout()
	withTimeout := func(l *ldap.Conn) *ldap.Conn {
		if ioTimeout > 0 {
			l.SetTimeout(ioTimeout)
		}
		return l
	}

	// LDAPS
	if raw, err := o.Dialer.DialTracked(ctx, "tcp", ldapsAddr); err == nil {
		tlsConn := tls.Client(raw, tlsConfig)
		// handshake now, bounded by the connect timeout, so a server that
		// accepts TCP but never speaks TLS cannot hang the scan
		handshakeCtx, cancel := context.WithTimeout(ctx, o.Dialer.ConnectTimeout())
		err = tlsConn.HandshakeContext(handshakeCtx)
		cancel()
		if err == nil {
			l := ldap.NewConn(tlsConn, true)
			l.Start()
			return withTimeout(l), transportLDAPS, nil
		}
		_ = raw.Close()
	}

	// LDAP with StartTLS
	logger.Warnf("Failed to connect to LDAPS on %s, trying LDAP with STARTTLS", ldapsAddr)
	raw, err := o.Dialer.DialTracked(ctx, "tcp", ldapAddr)
	if err != nil {
		return nil, 0, err
	}
	l := ldap.NewConn(raw, false)
	l.Start()
	// bound the StartTLS exchange and handshake, then lift the deadline:
	// afterwards go-ldap's request timeout governs the connection
	if ioTimeout > 0 {
		_ = raw.SetDeadline(time.Now().Add(ioTimeout))
	}
	err = l.StartTLS(tlsConfig)
	_ = raw.SetDeadline(time.Time{})
	if err == nil {
		return withTimeout(l), transportStartTLS, nil
	}
	_ = l.Close()

	// plain LDAP
	logger.Warnf("Failed to set up STARTTLS on %s, trying plain LDAP", ldapAddr)
	raw, err = o.Dialer.DialTracked(ctx, "tcp", ldapAddr)
	if err != nil {
		return nil, 0, err
	}
	l = ldap.NewConn(raw, false)
	l.Start()
	return withTimeout(l), transportPlain, nil
}

// newGSSAPIClient builds a Kerberos client from the AES key, KRB5CCNAME or the
// password. Its KDC exchanges go through --proxy when one is set.
func newGSSAPIClient(o LDAPOptions) (*gssapiClient, error) {
	if o.DCHostname == "" {
		return nil, errors.New("dcHostname is required for Kerberos (used as KDC and SPN host)")
	}

	// build krb5 config in memory — no temp files
	realm := strings.ToUpper(o.Domain)
	krb5Conf, err := newKrb5Config(realm, o.Host.String(), o.AESKey)
	if err != nil {
		return nil, fmt.Errorf("krb5 config: %w", err)
	}
	settings := []func(*client.Settings){client.DisablePAFXFAST(true)}
	if o.Dialer.Proxied() {
		settings = append(settings, client.SetProxyDialer(o.Dialer))
	}
	if o.Dialer != nil && o.Dialer.ConnectTimeout() > 0 {
		settings = append(settings, client.SetDialTimout(o.Dialer.ConnectTimeout()))
	}

	// an AES key given with --aes-key first, then the ccache (KRB5CCNAME),
	// then the password
	var krb *client.Client
	if len(o.AESKey) > 0 {
		krb, err = client.NewWithKey(o.Username, realm, o.AESKey, krb5Conf, settings...)
	} else if ccachePath := ccachePathFromEnv(); ccachePath != "" {
		ccache, err := credentials.LoadCCache(ccachePath)
		if err != nil {
			return nil, fmt.Errorf("gssapi: load ccache file: %w", err)
		}
		// a service ticket for the DC in the ccache serves too
		spn := []string{"ldap", strings.ToLower(o.DCHostname)}
		if krb, err = client.NewFromCCache(ccache, spn, krb5Conf, settings...); err != nil {
			// gokrb5 has no error value for a cache whose tickets do not fit
			if strings.Contains(err.Error(), "No usable TGT or ST") {
				return nil, fmt.Errorf("gssapi: ticket cache %s: %w (it holds %s; with service tickets only, --dc-hostname must name the host of its ldap ticket)",
					printable(ccachePath), err, cachedTickets(ccache))
			}
			return nil, fmt.Errorf("gssapi: ticket cache %s: %w", printable(ccachePath), err)
		}
	} else if o.Password != "" {
		krb, err = client.NewWithPassword(o.Username, realm, o.Password, krb5Conf, settings...)
	} else {
		return nil, errors.New("kerberos requires --aes-key, a KRB5CCNAME ccache or a password")
	}
	if err != nil {
		return nil, fmt.Errorf("gssapi: %w", err)
	}
	return &gssapiClient{krb: krb}, nil
}

func (c *LDAPConnection) Close() error {
	var first error
	if c.connection != nil {
		if err := c.connection.Close(); err != nil && first == nil {
			first = err
		}
	}
	if c.gssClient != nil {
		if err := c.gssClient.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// --- helpers ---

// NormalizeKRB5CCName removes the FILE: prefix of KRB5CCNAME. go-smb reads
// the variable as a bare path, so with the prefix, a common way to name a
// ticket cache, every SMB logon would go without the tickets.
func NormalizeKRB5CCName() {
	if strings.HasPrefix(os.Getenv("KRB5CCNAME"), "FILE:") {
		_ = os.Setenv("KRB5CCNAME", ccachePathFromEnv())
	}
}

// cachedTickets names the services of the tickets in a ticket cache.
func cachedTickets(cc *credentials.CCache) string {
	var spns []string
	for _, cred := range cc.GetEntries() {
		spns = append(spns, printable(cred.Server.PrincipalName.PrincipalNameString()))
	}
	if len(spns) == 0 {
		return "no tickets"
	}
	return "tickets for " + strings.Join(spns, ", ")
}

// ccachePathFromEnv returns the ticket cache KRB5CCNAME names, as a bare path
// or with the FILE: prefix; "" when the variable is not set. Other schemes
// (DIR:, KEYRING:, API:) are not handled.
func ccachePathFromEnv() string {
	return strings.TrimPrefix(os.Getenv("KRB5CCNAME"), "FILE:")
}

// newKrb5Config builds a minimal krb5 config in memory for the given AD realm
// and KDC address. KDC traffic goes over TCP only: UDP cannot go through the
// SOCKS proxy, and Active Directory's replies, which carry a PAC, are too big
// for UDP anyway. With an AES key the AS exchange asks only for that key's
// etype: a KDC may otherwise answer with the AES256 key of an account that
// has both, which an AES128 key cannot open.
func newKrb5Config(realm, kdcAddr string, aesKey []byte) (*config.Config, error) {
	var etypes string
	switch len(aesKey) {
	case 16:
		etypes = "  default_tkt_enctypes = aes128-cts-hmac-sha1-96\n"
	case 32:
		etypes = "  default_tkt_enctypes = aes256-cts-hmac-sha1-96\n"
	}
	confStr := fmt.Sprintf(`[libdefaults]
%s  default_realm = %s
  udp_preference_limit = 1
  dns_lookup_kdc = false
  dns_canonicalize_hostname = false
  rdns = false
[realms]
  %s = {
    kdc = %s:88
  }
[domain_realm]
  .%s = %s
  %s = %s
`, etypes, realm, realm, kdcAddr, strings.ToLower(realm), realm, strings.ToLower(realm), realm)

	return config.NewFromString(confStr)
}

// SearchComputers lists the computers under baseDN that match filter (see
// computerFilter), with their DNS name and operating system.
func (conn *LDAPConnection) SearchComputers(baseDN, filter string) (*ldap.SearchResult, error) {
	searchRequest := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		math.MaxInt32,
		0,
		false,
		filter,
		[]string{"dNSHostName", "operatingSystem", "operatingSystemVersion"},
		nil,
	)
	sr, err := conn.connection.SearchWithPaging(searchRequest, math.MaxInt32)
	if err != nil {
		return nil, err
	}
	return sr, nil
}

// SearchDFSServers returns the servers DFS links point to under baseDN: the
// targets of msDFS-Linkv2 objects and the remoteServerName of legacy fTDfs
// objects. Values that cannot be read are skipped.
func (conn *LDAPConnection) SearchDFSServers(baseDN string) ([]string, error) {
	searchRequest := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		math.MaxInt32,
		0,
		false,
		"(|(objectClass=msDFS-Linkv2)(objectClass=fTDfs))",
		[]string{"msDFS-TargetListv2", "remoteServerName"},
		nil,
	)
	sr, err := conn.connection.SearchWithPaging(searchRequest, math.MaxInt32)
	if err != nil {
		return nil, err
	}
	var servers []string
	for _, entry := range sr.Entries {
		if blob := entry.GetRawAttributeValue("msDFS-TargetListv2"); len(blob) > 0 {
			targets, err := parseDFSTargetList(blob)
			if err != nil {
				logger.Debugf("Skipping the DFS link %s: %v", printable(entry.DN), err)
			}
			servers = append(servers, targets...)
		}
		for _, v := range entry.GetAttributeValues("remoteServerName") {
			if server, ok := parseRemoteServerName(v); ok {
				servers = append(servers, server)
			}
		}
	}
	return servers, nil
}

func (conn *LDAPConnection) SearchForestDomains() ([]DomainPartition, error) {
	rootDSERequest := ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1,
		0,
		false,
		"(objectClass=*)",
		[]string{"configurationNamingContext"},
		nil,
	)
	rootDSEResult, err := conn.connection.Search(rootDSERequest)
	if err != nil {
		return nil, err
	}
	if len(rootDSEResult.Entries) == 0 {
		return nil, errors.New("empty rootDSE response")
	}

	configNC := rootDSEResult.Entries[0].GetAttributeValue("configurationNamingContext")
	if configNC == "" {
		return nil, errors.New("configurationNamingContext not found")
	}

	searchRequest := ldap.NewSearchRequest(
		configNC,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		math.MaxInt32,
		0,
		false,
		"(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=2)(dnsRoot=*)(nCName=*))",
		[]string{"dnsRoot", "nCName"},
		nil,
	)
	sr, err := conn.connection.SearchWithPaging(searchRequest, math.MaxInt32)
	if err != nil {
		return nil, err
	}

	return extractDomainPartitions(sr.Entries)
}

func extractDomainPartitions(entries []*ldap.Entry) ([]DomainPartition, error) {
	seen := make(map[string]struct{})
	results := make([]DomainPartition, 0, len(entries))
	for _, entry := range entries {
		name := strings.ToLower(strings.TrimSpace(entry.GetAttributeValue("dnsRoot")))
		baseDN := strings.TrimSpace(entry.GetAttributeValue("nCName"))
		if name == "" || baseDN == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		results = append(results, DomainPartition{Name: name, BaseDN: baseDN})
	}

	if len(results) == 0 {
		return nil, errors.New("no forest domains found")
	}

	return results, nil
}
