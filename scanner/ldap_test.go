package scanner

import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// fakeBinder records the bind calls bindLDAP makes.
type fakeBinder struct {
	gssErr, ntlmErr, bindErr error
	calls                    []string
}

func (f *fakeBinder) GSSAPIBind(c ldap.GSSAPIClient, spn, authzid string) error {
	f.calls = append(f.calls, "gssapi:"+spn)
	return f.gssErr
}

func (f *fakeBinder) NTLMBindWithHash(domain, user, hash string) error {
	f.calls = append(f.calls, "ntlm:"+domain+`\`+user)
	return f.ntlmErr
}

func (f *fakeBinder) Bind(user, password string) error {
	f.calls = append(f.calls, "simple:"+user)
	return f.bindErr
}

func (f *fakeBinder) NTLMBind(domain, user, password string) error {
	f.calls = append(f.calls, "ntlm-password:"+domain+`\`+user)
	return f.ntlmErr
}

func TestChooseBind(t *testing.T) {
	kerberos := LDAPOptions{Kerberos: true, Username: "u", Password: "p"}
	hash := LDAPOptions{Username: "u", Hash: "31d6cfe0d16ae931b73c59d7e0c089c0"}
	password := LDAPOptions{Username: "u", Password: "p"}

	tests := []struct {
		name string
		o    LDAPOptions
		t    ldapTransport
		want bindMethod
	}{
		{"kerberos over LDAPS", kerberos, transportLDAPS, bindGSSAPI},
		{"kerberos over plain", kerberos, transportPlain, bindGSSAPI},
		{"hash over plain", hash, transportPlain, bindNTLMHash},
		{"password over LDAPS", password, transportLDAPS, bindSimple},
		{"password over StartTLS", password, transportStartTLS, bindSimple},
		{"password over plain starts with NTLM", password, transportPlain, bindNTLMPassword},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := chooseBind(tt.o, tt.t); got != tt.want {
				t.Fatalf("chooseBind = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBindLDAP_KerberosFailureNoFallback(t *testing.T) {
	gssErr := errors.New("KDC_ERR_PREAUTH_FAILED")
	b := &fakeBinder{gssErr: gssErr}
	o := LDAPOptions{Kerberos: true, DCHostname: "DC01.corp.local", Username: "u", Password: "p", Domain: "corp.local"}
	err := bindLDAP(b, o, transportLDAPS, nil)
	if !errors.Is(err, gssErr) {
		t.Fatalf("bindLDAP returned %v, want the Kerberos error", err)
	}
	if !reflect.DeepEqual(b.calls, []string{"gssapi:ldap/dc01.corp.local"}) {
		t.Fatalf("a failed Kerberos bind must not fall back, calls: %v", b.calls)
	}
}

func TestBindLDAP_PasswordOverPlainUsesNTLM(t *testing.T) {
	b := &fakeBinder{}
	o := LDAPOptions{Host: net.ParseIP("10.0.0.1"), Username: "u", Password: "p", Domain: "corp.local"}
	if err := bindLDAP(b, o, transportPlain, nil); err != nil {
		t.Fatal(err)
	}
	// no simple bind: the password never crosses plain LDAP in clear text
	if !reflect.DeepEqual(b.calls, []string{`ntlm-password:corp.local\u`}) {
		t.Fatalf("calls: %v", b.calls)
	}
}

// adBindError is a bind refusal as Active Directory words it: result code 49
// with the reason in the data field.
func adBindError(data string) error {
	return &ldap.Error{
		ResultCode: ldap.LDAPResultInvalidCredentials,
		Err:        fmt.Errorf("80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data %s, v2580", data),
	}
}

// Without TLS, a server that refuses the NTLM bind for another reason than
// the credentials (NTLM is restricted, the account may not use it) still gets
// a simple bind, with no option to ask for it: the scan comes first.
func TestBindLDAP_PlainFallsBackToSimpleBind(t *testing.T) {
	refusals := map[string]error{
		"NTLM blocked":            adBindError("791"),
		"account restriction":     adBindError("52f"),
		"method not supported":    &ldap.Error{ResultCode: ldap.LDAPResultAuthMethodNotSupported, Err: errors.New("NTLM is disabled")},
		"not an LDAP result code": errors.New("unexpected NTLM challenge"),
	}
	for name, ntlmErr := range refusals {
		t.Run(name, func(t *testing.T) {
			b := &fakeBinder{ntlmErr: ntlmErr}
			o := LDAPOptions{Host: net.ParseIP("10.0.0.1"), Username: "u", Password: "p", Domain: "corp.local"}
			var err error
			out := captureLog(t, func() { err = bindLDAP(b, o, transportPlain, nil) })
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(b.calls, []string{`ntlm-password:corp.local\u`, "simple:u@corp.local"}) {
				t.Fatalf("calls: %v", b.calls)
			}
			// the operator is told that the password went out unprotected
			if !strings.Contains(out, "10.0.0.1") || !strings.Contains(out, "clear text") {
				t.Fatalf("the clear-text bind must be announced: %q", out)
			}
		})
	}
}

// A refusal of the credentials themselves is final: a simple bind with the
// same password would be a second failed logon towards the lockout threshold.
func TestBindLDAP_PlainRejectedCredentialsAreNotRetried(t *testing.T) {
	for _, data := range []string{"525", "52e", "532", "533", "701", "773", "775"} {
		t.Run(data, func(t *testing.T) {
			rejected := adBindError(data)
			b := &fakeBinder{ntlmErr: rejected}
			o := LDAPOptions{Host: net.ParseIP("10.0.0.1"), Username: "u", Password: "p", Domain: "corp.local"}
			err := bindLDAP(b, o, transportPlain, nil)
			if !errors.Is(err, rejected) {
				t.Fatalf("bindLDAP returned %v, want the NTLM rejection", err)
			}
			if !reflect.DeepEqual(b.calls, []string{`ntlm-password:corp.local\u`}) {
				t.Fatalf("rejected credentials must not be sent again, calls: %v", b.calls)
			}
		})
	}
}

// A server that wants the bind signed or encrypted says so to the NTLM bind
// and would say it to the simple bind too: the password would go out in
// clear text for nothing.
func TestBindLDAP_PlainNoSimpleBindWhereItCannotWork(t *testing.T) {
	for name, code := range map[string]uint16{
		"signing required": ldap.LDAPResultStrongAuthRequired,
		"TLS required":     ldap.LDAPResultConfidentialityRequired,
	} {
		t.Run(name, func(t *testing.T) {
			refused := &ldap.Error{ResultCode: code, Err: errors.New("00002028: LdapErr: DSID-0C090259, comment: The server requires binds to turn on integrity checking if SSL\\TLS are not already active on the connection, data 0, v4563")}
			b := &fakeBinder{ntlmErr: refused}
			o := LDAPOptions{Host: net.ParseIP("10.0.0.1"), Username: "u", Password: "p", Domain: "corp.local"}
			err := bindLDAP(b, o, transportPlain, nil)
			if !errors.Is(err, refused) {
				t.Fatalf("bindLDAP returned %v, want the server's refusal", err)
			}
			if !reflect.DeepEqual(b.calls, []string{`ntlm-password:corp.local\u`}) {
				t.Fatalf("the password must not be sent where the bind cannot succeed, calls: %v", b.calls)
			}
		})
	}
}

func TestBindLDAP_PlainBothBindsFail(t *testing.T) {
	bindErr := errors.New("connection reset")
	b := &fakeBinder{ntlmErr: adBindError("791"), bindErr: bindErr}
	o := LDAPOptions{Host: net.ParseIP("10.0.0.1"), Username: "u", Password: "p", Domain: "corp.local"}
	var err error
	captureLog(t, func() { err = bindLDAP(b, o, transportPlain, nil) })
	if !errors.Is(err, bindErr) {
		t.Fatalf("bindLDAP returned %v, want the simple bind error", err)
	}
}

func TestBindLDAP_SimpleUsesUPN(t *testing.T) {
	b := &fakeBinder{}
	o := LDAPOptions{Username: "jdoe", Password: "p", Domain: "corp.local"}
	if err := bindLDAP(b, o, transportStartTLS, nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b.calls, []string{"simple:jdoe@corp.local"}) {
		t.Fatalf("calls: %v", b.calls)
	}
}

func TestBindLDAP_HashOverPlain(t *testing.T) {
	b := &fakeBinder{}
	o := LDAPOptions{Username: "jdoe", Hash: "31d6cfe0d16ae931b73c59d7e0c089c0", Domain: "corp.local"}
	if err := bindLDAP(b, o, transportPlain, nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b.calls, []string{`ntlm:corp.local\jdoe`}) {
		t.Fatalf("calls: %v", b.calls)
	}
}

func TestIsLDAPReferral(t *testing.T) {
	if isLDAPReferral(nil) {
		t.Fatal("nil should not be treated as a referral")
	}
	if isLDAPReferral(fmt.Errorf("plain error")) {
		t.Fatal("non-LDAP error should not be a referral")
	}

	refErr := &ldap.Error{ResultCode: ldap.LDAPResultReferral, Err: fmt.Errorf("ref")}
	if !isLDAPReferral(refErr) {
		t.Fatal("LDAPResultReferral should be detected")
	}

	other := &ldap.Error{ResultCode: ldap.LDAPResultOperationsError, Err: fmt.Errorf("other")}
	if isLDAPReferral(other) {
		t.Fatal("non-referral LDAP error should return false")
	}

	wrapped := fmt.Errorf("context: %w", refErr)
	if !isLDAPReferral(wrapped) {
		t.Fatal("wrapped referral should be detected via errors.As")
	}
}

func TestGetBaseDN(t *testing.T) {
	tests := []struct {
		name   string
		domain string
		want   string
	}{
		{name: "single label", domain: "corp", want: "dc=corp"},
		{name: "two labels", domain: "corp.local", want: "dc=corp,dc=local"},
		{name: "three labels", domain: "child.corp.local", want: "dc=child,dc=corp,dc=local"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := GetBaseDN(tt.domain); got != tt.want {
				t.Fatalf("GetBaseDN(%q) = %q, want %q", tt.domain, got, tt.want)
			}
		})
	}
}

func TestExtractDomainPartitions(t *testing.T) {
	entries := []*ldap.Entry{
		{
			Attributes: []*ldap.EntryAttribute{
				{Name: "dnsRoot", Values: []string{"corp.local"}},
				{Name: "nCName", Values: []string{"DC=corp,DC=local"}},
			},
		},
		{
			Attributes: []*ldap.EntryAttribute{
				{Name: "dnsRoot", Values: []string{"CHILD.corp.local"}},
				{Name: "nCName", Values: []string{"DC=child,DC=corp,DC=local"}},
			},
		},
		{
			Attributes: []*ldap.EntryAttribute{
				{Name: "dnsRoot", Values: []string{"corp.local"}},
				{Name: "nCName", Values: []string{"DC=corp,DC=local"}},
			},
		},
		{
			Attributes: []*ldap.EntryAttribute{
				{Name: "dnsRoot", Values: []string{""}},
				{Name: "nCName", Values: []string{"DC=ignored,DC=local"}},
			},
		},
	}

	got, err := extractDomainPartitions(entries)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("expected 2 partitions after filtering/dedup, got %d", len(got))
	}
	if got[0].Name != "corp.local" || got[0].BaseDN != "DC=corp,DC=local" {
		t.Fatalf("unexpected first partition: %#v", got[0])
	}
	if got[1].Name != "child.corp.local" || got[1].BaseDN != "DC=child,DC=corp,DC=local" {
		t.Fatalf("unexpected second partition: %#v", got[1])
	}
}

func TestExtractDomainPartitions_NoUsableDomains(t *testing.T) {
	_, err := extractDomainPartitions([]*ldap.Entry{{
		Attributes: []*ldap.EntryAttribute{{Name: "dnsRoot", Values: []string{""}}},
	}})
	if err == nil {
		t.Fatal("expected error when no valid forest domains are present")
	}
}
