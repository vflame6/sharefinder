package cmd

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vflame6/sharefinder/scanner"
)

func TestParseAESKey(t *testing.T) {
	aes128 := "00112233445566778899aabbccddeeff"
	aes256 := aes128 + aes128
	for _, tc := range []struct {
		in   string
		size int // bytes, 0 for an error
	}{
		{aes128, 16},
		{aes256, 32},
		{"00112233445566778899AABBCCDDEEFF", 16},
		{aes128[:30], 0},                        // too short
		{aes128 + "0011223344", 0},              // neither 128 nor 256 bits
		{"zz112233445566778899aabbccddeeff", 0}, // not hex
		{"", 0},
	} {
		key, err := parseAESKey(tc.in)
		switch {
		case tc.size == 0 && err == nil:
			t.Errorf("parseAESKey(%q) accepted a bad key", tc.in)
		case tc.size != 0 && (err != nil || len(key) != tc.size):
			t.Errorf("parseAESKey(%q) = %d bytes, %v; want %d bytes", tc.in, len(key), err, tc.size)
		}
	}
}

func TestResolvePassword(t *testing.T) {
	type env map[string]string
	tests := []struct {
		name      string
		flag      string
		flagSet   bool
		hash, aes string
		kerberos  bool
		env       env
		tty       bool
		want      string
		prompted  bool
	}{
		{name: "-p wins, also when empty", flag: "", flagSet: true, env: env{"SHAREFINDER_PASSWORD": "fromenv"}, tty: true, want: ""},
		{name: "-p value", flag: "Secret1", flagSet: true, tty: true, want: "Secret1"},
		{name: "environment", env: env{"SHAREFINDER_PASSWORD": "fromenv"}, tty: true, want: "fromenv"},
		{name: "a hash needs no password, also with the variable set", hash: "aad3b435b51404ee", env: env{"SHAREFINDER_PASSWORD": "fromenv"}, tty: true, want: ""},
		{name: "an AES key needs no password", aes: "00112233445566778899aabbccddeeff", kerberos: true, tty: true, want: ""},
		{name: "a Kerberos ccache needs no password", kerberos: true, env: env{"KRB5CCNAME": "/tmp/krb5cc_1000"}, tty: true, want: ""},
		{name: "a ccache does not apply to NTLM", env: env{"KRB5CCNAME": "/tmp/krb5cc_1000"}, tty: true, want: "typed", prompted: true},
		{name: "prompt on a terminal", tty: true, want: "typed", prompted: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prompted := false
			src := secretSource{
				getenv: func(k string) string { return tt.env[k] },
				isTTY:  func() bool { return tt.tty },
				prompt: func() (string, error) { prompted = true; return "typed", nil },
			}
			got, err := resolvePassword(tt.flag, tt.flagSet, tt.hash, tt.aes, tt.kerberos, src)
			if err != nil || got != tt.want || prompted != tt.prompted {
				t.Fatalf("resolvePassword = %q, %v (prompted %v); want %q (prompted %v)", got, err, prompted, tt.want, tt.prompted)
			}
		})
	}

	// cron, sudo dropping the variable, ssh without -t: an empty password
	// would count one failed logon against the account on every run
	noTerminal := secretSource{
		getenv: func(string) string { return "" },
		isTTY:  func() bool { return false },
		prompt: func() (string, error) { t.Fatal("no prompt without a terminal"); return "", nil },
	}
	if _, err := resolvePassword("", false, "", "", false, noTerminal); err == nil || !strings.Contains(err.Error(), PasswordEnv) || !strings.Contains(err.Error(), "-p ''") {
		t.Fatalf("no password and no terminal must stop the run, saying how to give one: %v", err)
	}

	failing := secretSource{
		getenv: func(string) string { return "" },
		isTTY:  func() bool { return true },
		prompt: func() (string, error) { return "", errors.New("read failed") },
	}
	if _, err := resolvePassword("", false, "", "", false, failing); err == nil {
		t.Fatal("a failed prompt is an error, not an empty password")
	}
}

func TestExecuteAuth_AESKey(t *testing.T) {
	key := "00112233445566778899aabbccddeeff"
	for name, tc := range map[string]struct {
		aes      string
		kerberos bool
		want     string
	}{
		"needs -k":      {aes: key, want: "-k"},
		"must be a key": {aes: "abcd", kerberos: true, want: "--aes-key"},
	} {
		s, err := CreateScanner(validConfig())
		if err != nil {
			t.Fatal(err)
		}
		err = ExecuteAuth(context.Background(), s, "192.0.2.1", `CORP\jdoe`, "", "", tc.aes, false, tc.kerberos, "dc01", nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ExecuteAuth = %v, want an error naming %s", name, err, tc.want)
		}
	}

	s, err := CreateScanner(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	s.Options.Discovery.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // no scan: only the options are of interest
	_ = ExecuteAuth(ctx, s, "192.0.2.1", `CORP\jdoe`, "", "", key, false, true, "dc01", nil)
	if len(s.Options.AESKey) != 16 || s.Options.Password != "" {
		t.Fatalf("AES key %x, password %q", s.Options.AESKey, s.Options.Password)
	}
}

// Ctrl+C at the password prompt restores the terminal's echo and ends the
// program at once; it is neither swallowed nor leaves the echo off.
func TestInterruptibleRead(t *testing.T) {
	interrupt := make(chan os.Signal, 1)
	blocked := make(chan struct{})
	restored, exited := make(chan struct{}), make(chan int, 1)
	go func() {
		_, _ = interruptibleRead(
			func() ([]byte, error) { <-blocked; return nil, errors.New("closed") },
			func() { close(restored) },
			interrupt,
			func(code int) { exited <- code; close(blocked) },
		)
	}()
	interrupt <- os.Interrupt
	select {
	case code := <-exited:
		if code != 130 {
			t.Fatalf("exit code %d, want 130", code)
		}
	case <-time.After(time.Second):
		t.Fatal("Ctrl+C at the prompt must end the program")
	}
	select {
	case <-restored:
	default:
		t.Fatal("the terminal must be restored before exiting")
	}

	// an answered prompt leaves the signal alone
	got, err := interruptibleRead(func() ([]byte, error) { return []byte("typed"), nil }, func() { t.Error("restore without Ctrl+C") }, make(chan os.Signal), func(int) { t.Error("exit without Ctrl+C") })
	if err != nil || string(got) != "typed" {
		t.Fatalf("read = %q, %v", got, err)
	}
}

func TestPromptLabel(t *testing.T) {
	var buf bytes.Buffer
	src := terminalSecrets(&buf, `Password for CORP\jdoe: `, func() bool { return true }, func() ([]byte, error) { return []byte("typed"), nil })
	got, err := src.prompt()
	if err != nil || got != "typed" {
		t.Fatalf("prompt = %q, %v", got, err)
	}
	if buf.String() != "Password for CORP\\jdoe: \n" {
		t.Fatalf("the prompt goes to the terminal, the typed password does not: %q", buf.String())
	}
}

// credentialScanner returns a scanner for tests of the account flags, and a
// context that is already cancelled: nothing is scanned or dialled.
func credentialScanner(t *testing.T) (*scanner.Scanner, context.Context) {
	t.Helper()
	s, err := CreateScanner(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	s.Options.Discovery.Enabled = false
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return s, ctx
}

// auth and hunt take the same account flags and refuse the same mistakes.
func TestExecuteAuthAndHunt_RefuseBadCredentials(t *testing.T) {
	const ntHash, aesKey = "aad3b435b51404eeaad3b435b51404ee", "00112233445566778899aabbccddeeff"
	tests := []struct {
		name                             string
		username, password, hash, aesKey string
		kerberos                         bool
		dcHostname                       string
		want                             string // part of the error
	}{
		{name: "a password and a hash", username: `CORP\jdoe`, password: "x", hash: ntHash, want: "--password can't be used with --hashes"},
		{name: "a username without a domain", username: "jdoe", password: "x", want: `DOMAIN\username`},
		{name: "a username with two domains", username: `A\B\jdoe`, password: "x", want: `DOMAIN\username`},
		{name: "a hash that is not hex", username: `CORP\jdoe`, hash: "zz", want: "--hashes is not hex"},
		{name: "an AES key without -k", username: `CORP\jdoe`, aesKey: aesKey, want: "add -k"},
		{name: "an AES key of a wrong size", username: `CORP\jdoe`, aesKey: "abcd", kerberos: true, dcHostname: "dc01", want: "--aes-key must be"},
		{name: "-k without --dc-hostname", username: `CORP\jdoe`, password: "x", kerberos: true, want: "--dc-hostname"},
	}
	for _, tt := range tests {
		for _, command := range []string{"auth", "hunt"} {
			t.Run(command+" with "+tt.name, func(t *testing.T) {
				s, ctx := credentialScanner(t)
				var err error
				if command == "auth" {
					err = ExecuteAuth(ctx, s, "192.0.2.1", tt.username, tt.password, tt.hash, tt.aesKey, false, tt.kerberos, tt.dcHostname, nil)
				} else {
					err = ExecuteHunt(ctx, s, tt.username, tt.password, tt.hash, tt.aesKey, tt.kerberos, tt.dcHostname, HuntConfig{DC: net.ParseIP("192.0.2.1")})
				}
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("error = %v, want one saying %q", err, tt.want)
				}
			})
		}
	}
}

func TestExecuteAuth_SetsCredentials(t *testing.T) {
	const ntHash = "aad3b435b51404eeaad3b435b51404ee"
	t.Run("a domain account keeps its case", func(t *testing.T) {
		s, ctx := credentialScanner(t)
		_ = ExecuteAuth(ctx, s, "192.0.2.1", `CORP\JDoe`, "Secret1", "", "", false, false, "", nil)
		if o := s.Options; o.Domain != "CORP" || o.Username != "JDoe" || o.Password != "Secret1" || o.LocalAuth || o.Kerberos {
			t.Fatalf("options: domain %q, username %q, password %q, local %v, kerberos %v", o.Domain, o.Username, o.Password, o.LocalAuth, o.Kerberos)
		}
	})
	t.Run("a local account has no domain", func(t *testing.T) {
		s, ctx := credentialScanner(t)
		_ = ExecuteAuth(ctx, s, "192.0.2.1", "tester", "Secret1", "", "", true, false, "", nil)
		if o := s.Options; o.Domain != "" || o.Username != "tester" || !o.LocalAuth {
			t.Fatalf("options: domain %q, username %q, local %v", o.Domain, o.Username, o.LocalAuth)
		}
	})
	t.Run("a hash is kept as text for LDAP and as bytes for SMB", func(t *testing.T) {
		s, ctx := credentialScanner(t)
		_ = ExecuteAuth(ctx, s, "192.0.2.1", `CORP\jdoe`, "", ntHash, "", false, false, "", nil)
		if o := s.Options; o.Hash != ntHash || len(o.HashBytes) != 16 || o.Password != "" {
			t.Fatalf("options: hash %q, %d hash bytes, password %q", o.Hash, len(o.HashBytes), o.Password)
		}
	})
	t.Run("Kerberos with the DC", func(t *testing.T) {
		s, ctx := credentialScanner(t)
		_ = ExecuteAuth(ctx, s, "192.0.2.1", `CORP\jdoe`, "Secret1", "", "", false, true, "dc01", net.ParseIP("192.0.2.53"))
		if o := s.Options; !o.Kerberos || o.DCHostname != "dc01" || !o.DomainController.Equal(net.ParseIP("192.0.2.53")) {
			t.Fatalf("options: kerberos %v, DC %q at %v", o.Kerberos, o.DCHostname, o.DomainController)
		}
	})
}

// LDAP and DNS names are lower case: hunt lower-cases the account.
func TestExecuteHunt_SetsCredentials(t *testing.T) {
	s, ctx := credentialScanner(t)
	err := ExecuteHunt(ctx, s, `CORP\JDoe`, "Secret1", "", "", false, "", HuntConfig{DC: net.ParseIP("192.0.2.1")})
	if err == nil {
		t.Fatal("the DC must not be reached with a cancelled context")
	}
	if o := s.Options; o.Domain != "corp" || o.Username != "jdoe" || o.Password != "Secret1" || o.LocalAuth || !o.DomainController.Equal(net.ParseIP("192.0.2.1")) {
		t.Fatalf("options: domain %q, username %q, password %q, local %v, DC %v", o.Domain, o.Username, o.Password, o.LocalAuth, o.DomainController)
	}
}

// matrix refuses the same Kerberos mistakes, in the same words.
func TestExecuteMatrix_RefusesBadKerberosFlags(t *testing.T) {
	passwordIDs, err := scanner.BuildIdentities([]string{`CORP\a`}, []string{"x"}, nil, nil, false, false, false, "")
	if err != nil {
		t.Fatal(err)
	}
	keyIDs, err := scanner.BuildIdentities([]string{`CORP\a`}, nil, nil, []string{"00112233445566778899aabbccddeeff"}, false, false, false, "")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		ids  []scanner.Identity
		k    MatrixConfig
		want string
	}{
		"-k without --dc-hostname": {passwordIDs, MatrixConfig{Kerberos: true}, "--kerberos can't be used without --dc-hostname"},
		"an AES key without -k":    {keyIDs, MatrixConfig{}, "--aes-key is a Kerberos key: add -k"},
	} {
		s, ctx := credentialScanner(t)
		if err := ExecuteMatrix(ctx, s, "192.0.2.1", tc.ids, tc.k); err == nil || err.Error() != tc.want {
			t.Errorf("%s: error = %v, want %q", name, err, tc.want)
		}
	}
}
