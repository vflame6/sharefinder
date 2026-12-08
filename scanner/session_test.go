package scanner

import (
	"context"
	"errors"
	"testing"
	"time"
)

// fakeSession stands in for a go-smb connection after negotiation.
type fakeSession struct {
	setupErr    error
	guest, null bool
	domains     []string
	setups      int
}

func (f *fakeSession) SessionSetup() error     { f.setups++; return f.setupErr }
func (f *fakeSession) IsGuestSession() bool    { return f.guest }
func (f *fakeSession) IsNullSession() bool     { return f.null }
func (f *fakeSession) ServerDomains() []string { return f.domains }

// fakeConn is a negotiated connection that records Close.
type fakeConn struct {
	*fakeSession
	closed bool
}

func (f *fakeConn) Close() { f.closed = true }

func TestFreshSession_RenegotiatesAfterLongWait(t *testing.T) {
	stale := &fakeConn{fakeSession: &fakeSession{setupErr: errors.New("Remote connection has closed!")}}
	fresh := &fakeConn{fakeSession: &fakeSession{}}
	redials := 0
	f := &freshSession{
		conn:    stale,
		ready:   time.Now().Add(-10 * time.Second), // waited at the guard
		maxIdle: time.Second,
		redial:  func() (sessionConn, error) { redials++; return fresh, nil },
		host:    "10.0.0.5",
	}
	if err := f.SessionSetup(); err != nil {
		t.Fatalf("SessionSetup after a long wait = %v, want a logon on a fresh connection", err)
	}
	if redials != 1 || !stale.closed || stale.setups != 0 || fresh.setups != 1 {
		t.Fatalf("redials %d, stale closed %v, stale setups %d, fresh setups %d", redials, stale.closed, stale.setups, fresh.setups)
	}
}

func TestFreshSession_KeepsRecentConnection(t *testing.T) {
	conn := &fakeConn{fakeSession: &fakeSession{}}
	f := &freshSession{conn: conn, ready: time.Now(), maxIdle: time.Minute, host: "10.0.0.5",
		redial: func() (sessionConn, error) { t.Fatal("must not redial a fresh connection"); return nil, nil }}
	if err := f.SessionSetup(); err != nil || conn.setups != 1 {
		t.Fatalf("SessionSetup = %v, setups %d", err, conn.setups)
	}
}

func TestFreshSession_RedialFailureIsConnectionError(t *testing.T) {
	f := &freshSession{
		conn:    &fakeConn{fakeSession: &fakeSession{}},
		ready:   time.Now().Add(-time.Hour),
		maxIdle: time.Second,
		redial:  func() (sessionConn, error) { return nil, errors.New("connection refused") },
		host:    "10.0.0.5",
	}
	err := f.SessionSetup()
	var stageErr *StageError
	if !errors.As(err, &stageErr) || stageErr.Stage != StageConnect {
		t.Fatalf("a failed re-dial is a connection error, got %#v", err)
	}
	if IsCredentialRejection(err) {
		t.Fatal("a failed re-dial says nothing about the credentials")
	}
}

func TestAccountScope_ForeignHost(t *testing.T) {
	tests := []struct {
		name    string
		scope   accountScope
		domains []string
		want    bool
	}{
		{"same NetBIOS domain", accountScope{Domain: "CORP"}, []string{"CORP", "corp.local"}, false},
		{"same DNS domain", accountScope{Domain: "corp.local"}, []string{"CORP", "corp.local"}, false},
		{"case-insensitive", accountScope{Domain: "corp"}, []string{"CORP", ""}, false},
		{"NetBIOS name given, only DNS name reported", accountScope{Domain: "CORP"}, []string{"", "corp.local"}, false},
		{"workgroup NAS", accountScope{Domain: "CORP"}, []string{"WORKGROUP", ""}, true},
		{"standalone host", accountScope{Domain: "corp.local"}, []string{"WS01", "ws01"}, true},
		{"no target info (Kerberos)", accountScope{Domain: "CORP"}, nil, false},
		{"local accounts", accountScope{LocalAuth: true}, []string{"CORP", "corp.local"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.scope.foreignHost(tt.domains); got != tt.want {
				t.Fatalf("foreignHost(%v) = %v, want %v", tt.domains, got, tt.want)
			}
		})
	}
}

func TestEstablishSession_ForeignRejectionIsHostLevel(t *testing.T) {
	session := &fakeSession{setupErr: logonFailure(), domains: []string{"WORKGROUP", ""}}
	_, err := establishSession(context.Background(), session, AuthUser, NewAuthGuard(5), "10.0.0.9", accountScope{Domain: "CORP"})
	var hr *hostRejection
	if !errors.As(err, &hr) {
		t.Fatalf("a rejection by a host outside the domain must be host-level, got %#v", err)
	}
	if !IsCredentialRejection(err) {
		t.Fatal("it is still a credential rejection for that host")
	}

	session = &fakeSession{setupErr: logonFailure(), domains: []string{"CORP", "corp.local"}}
	_, err = establishSession(context.Background(), session, AuthUser, NewAuthGuard(5), "10.0.0.5", accountScope{Domain: "CORP"})
	if errors.As(err, &hr) {
		t.Fatal("a rejection by a host in the credential's domain must count against the account")
	}
}

func TestEstablishSession(t *testing.T) {
	setupErr := errors.New("negotiation broke")
	tests := []struct {
		name     string
		session  *fakeSession
		mode     AuthMode
		wantType string
		wantErr  error
	}{
		{name: "user credentials", session: &fakeSession{}, mode: AuthUser, wantType: "user"},
		{name: "user credentials mapped to guest", session: &fakeSession{guest: true}, mode: AuthUser, wantErr: ErrGuestFallback},
		{name: "guest probe", session: &fakeSession{guest: true}, mode: AuthGuest, wantType: "guest"},
		{name: "guest probe accepted as user", session: &fakeSession{}, mode: AuthGuest, wantType: "user"},
		{name: "null session", session: &fakeSession{null: true}, mode: AuthNull, wantType: "null"},
		{name: "null session mapped to guest", session: &fakeSession{null: true, guest: true}, mode: AuthNull, wantType: "guest"},
		{name: "setup error", session: &fakeSession{setupErr: setupErr}, mode: AuthNull, wantErr: setupErr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			guard := NewAuthGuard(5)
			got, err := establishSession(context.Background(), tt.session, tt.mode, guard, "10.0.0.5", accountScope{})
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				var stageErr *StageError
				if !errors.As(err, &stageErr) || stageErr.Stage != StageAuth || stageErr.Host != "10.0.0.5" {
					t.Fatalf("error must be an authentication StageError for the host, got %#v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.wantType {
				t.Fatalf("session type = %q, want %q", got, tt.wantType)
			}
		})
	}
}

func TestEstablishSession_GuestFallbackCountsAsRejection(t *testing.T) {
	guard := NewAuthGuard(1)
	_, err := establishSession(context.Background(), &fakeSession{guest: true}, AuthUser, guard, "10.0.0.5", accountScope{})
	if !errors.Is(err, ErrGuestFallback) {
		t.Fatalf("error = %v, want ErrGuestFallback", err)
	}
	if guard.Failures() != 1 || guard.Err() == nil {
		t.Fatalf("a guest-mapped logon must count as rejected credentials (failures %d, tripped %v)", guard.Failures(), guard.Err())
	}
}

func TestEstablishSession_GuestProbeIsNotGuarded(t *testing.T) {
	guard := NewAuthGuard(1)
	session := &fakeSession{setupErr: ErrGuestFallback}
	_, _ = establishSession(context.Background(), session, AuthGuest, guard, "10.0.0.5", accountScope{})
	if guard.Failures() != 0 {
		t.Fatal("guest and null probes must not count towards --max-auth-failures")
	}
}

// formsSession is a connection to a server from before NTLMSSP: each logon
// fails as outcomes say, and after a refusal it has another form to send
// while outcomes last.
type formsSession struct {
	fakeSession
	outcomes []error
}

func (f *formsSession) SessionSetup() error {
	err := f.outcomes[f.setups]
	f.setups++
	return err
}

func (f *formsSession) nextAnswer() bool       { return f.setups < len(f.outcomes) }
func (f *formsSession) answersChallenge() bool { return true }

// A server that refuses the first form of the logon and has another gets
// the second, under the guard like the first.
func TestEstablishSession_SecondFormOfTheLogon(t *testing.T) {
	guard := NewAuthGuard(5)
	session := &formsSession{outcomes: []error{logonFailure(), nil}}
	got, err := establishSession(context.Background(), session, AuthUser, guard, "10.0.0.5", accountScope{})
	if err != nil || got != SessionUser || session.setups != 2 {
		t.Fatalf("establishSession = %q, %v after %d logon(s); want a user session after 2", got, err, session.setups)
	}
	if guard.Failures() != 0 {
		t.Errorf("%d failures, want 0: the server took the credentials", guard.Failures())
	}

	session = &formsSession{outcomes: []error{logonFailure(), logonFailure()}}
	_, err = establishSession(context.Background(), session, AuthUser, guard, "10.0.0.5", accountScope{})
	if !IsCredentialRejection(err) || classify(err) != StageAuth || session.setups != 2 || guard.Failures() != 2 {
		t.Errorf("establishSession = %v after %d logon(s), %d failures; want a rejection after 2, both counted", err, session.setups, guard.Failures())
	}

	// without a guard both forms are sent as well
	session = &formsSession{outcomes: []error{logonFailure(), nil}}
	if _, err := establishSession(context.Background(), session, AuthUser, nil, "10.0.0.5", accountScope{}); err != nil || session.setups != 2 {
		t.Errorf("no guard: %v after %d logon(s)", err, session.setups)
	}

	// a server that lets the user in as Guest has refused the credentials too
	guest := &formsSession{outcomes: []error{nil, nil}}
	guest.guest = true
	_, err = establishSession(context.Background(), guest, AuthUser, NewAuthGuard(5), "10.0.0.5", accountScope{})
	if !errors.Is(err, ErrGuestFallback) || guest.setups != 2 {
		t.Errorf("guest: %v after %d logon(s), want the guest fallback after 2", err, guest.setups)
	}
}

// The connection that waited at the guard is the one asked for another form.
func TestFreshSession_AsksItsConnectionForAnotherForm(t *testing.T) {
	type formsConn struct {
		*formsSession
		fakeCloser
	}
	conn := formsConn{formsSession: &formsSession{outcomes: []error{logonFailure(), nil}}}
	fresh := &freshSession{conn: conn}
	if err := fresh.SessionSetup(); err == nil || !fresh.nextAnswer() {
		t.Errorf("SessionSetup = %v; the connection has another form", err)
	}
	if err := fresh.SessionSetup(); err != nil || fresh.nextAnswer() {
		t.Errorf("SessionSetup = %v; no form is left", err)
	}
	if (&freshSession{conn: &fakeConn{fakeSession: &fakeSession{}}}).nextAnswer() {
		t.Error("a connection of the newer protocols has one form of logon")
	}
}

type fakeCloser struct{}

func (fakeCloser) Close() {}

// unprovenSession is a connection whose logon shows nothing about the
// credentials: an SMB1 session nothing was signed in.
type unprovenSession struct{ fakeSession }

func (*unprovenSession) unprovenLogon() bool { return true }

// The session is the user's, as far as anybody can tell, and the scan goes
// on with it. The guard has learnt nothing.
func TestEstablishSession_UnprovenLogon(t *testing.T) {
	guard := NewAuthGuard(3)
	session := &unprovenSession{}
	got, err := establishSession(context.Background(), session, AuthUser, guard, "10.0.0.5", accountScope{})
	if err != nil || got != SessionUser {
		t.Fatalf("establishSession = %q, %v", got, err)
	}
	if guard.Verified() || guard.Failures() != 0 {
		t.Errorf("verified %v, %d failures; want neither", guard.Verified(), guard.Failures())
	}
	if got, err := establishSession(context.Background(), session, AuthUser, nil, "10.0.0.5", accountScope{}); err != nil || got != SessionUser {
		t.Errorf("no guard: %q, %v", got, err)
	}
	// a logon of the newer protocols shows the credentials to be right
	if _, err := establishSession(context.Background(), &fakeSession{}, AuthUser, guard, "10.0.0.5", accountScope{}); err != nil || !guard.Verified() {
		t.Errorf("SMB 2/3: %v, verified %v", err, guard.Verified())
	}
}

// singleForm is a connection that could answer a challenge and has none to
// answer: an SMB1 server with extended security.
type singleForm struct{ fakeSession }

func (*singleForm) answersChallenge() bool { return false }
func (*singleForm) nextAnswer() bool       { return false }

// Only a logon that may take two forms waits for its turn. Every other one
// goes out as before, side by side with the rest, also while a host of the
// old kind is busy with its own.
func TestEstablishSession_OnlyTwoFormLogonsTakeTurns(t *testing.T) {
	guard := NewAuthGuard(3)
	guard.turn <- struct{}{} // a host from before NTLMSSP is logging on
	defer func() { <-guard.turn }()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for name, session := range map[string]sessionSetupper{"SMB 2/3": &fakeSession{}, "SMB1 with extended security": &singleForm{}} {
		if _, err := establishSession(ctx, session, AuthUser, guard, "10.0.0.5", accountScope{}); err != nil {
			t.Errorf("%s: %v; it must not wait for the turn of a host of another kind", name, err)
		}
	}
	short, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	waiting := &formsSession{outcomes: []error{nil}}
	if _, err := establishSession(short, waiting, AuthUser, guard, "10.0.0.5", accountScope{}); err == nil || waiting.setups != 0 {
		t.Errorf("a second host from before NTLMSSP: %v after %d logon(s); it waits for its turn", err, waiting.setups)
	}
}

// A server from before NTLMSSP names its domain by the NetBIOS name alone,
// which need not be the first label of the DNS name the credentials carry.
// Wherever it stands in that name, the server is one of the domain: its
// refusals count.
func TestAccountScope_NetBIOSNameAmongTheLabels(t *testing.T) {
	scope := accountScope{Domain: "ad.contoso.com"}
	for domain, foreign := range map[string]bool{"CONTOSO": false, "AD": false, "WORKGROUP": true, "FABRIKAM": true} {
		if got := scope.foreignHost([]string{domain}); got != foreign {
			t.Errorf("a server of %s: foreign = %v, want %v", domain, got, foreign)
		}
	}
}

// A server that names itself in an NTLM challenge gives both names of its
// domain, and is judged by them as before.
func TestAccountScope_TwoNamesAreJudgedAsBefore(t *testing.T) {
	scope := accountScope{Domain: "ad.contoso.com"}
	if !scope.foreignHost([]string{"CONTOSO", "contoso.com"}) {
		t.Error("a server of contoso.com is not one of ad.contoso.com")
	}
	if scope.foreignHost([]string{"AD", "ad.contoso.com"}) {
		t.Error("a server of ad.contoso.com is one of ad.contoso.com")
	}
}
