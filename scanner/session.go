package scanner

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jfjallid/go-smb/smb"
)

// Session types reported on the host line and in the outputs.
const (
	SessionUser  = "user"
	SessionGuest = "guest"
	SessionNull  = "null"
)

// sessionSetupper is the part of a negotiated connection that logs on.
type sessionSetupper interface {
	SessionSetup() error
	IsGuestSession() bool
	IsNullSession() bool
	// ServerDomains returns the NetBIOS and DNS domain the server announced
	// in its NTLM challenge; empty without NTLM.
	ServerDomains() []string
}

// accountScope tells which hosts validate the credential's account.
type accountScope struct {
	Domain    string // the credential's domain, NetBIOS or DNS form
	LocalAuth bool   // --local-auth: every host has its own accounts
}

// foreignHost reports whether a host that announced serverDomains does not
// validate the credential's account. Without an announced domain (Kerberos)
// the host is assumed to be in the domain.
func (a accountScope) foreignHost(serverDomains []string) bool {
	if a.LocalAuth {
		return true
	}
	if a.Domain == "" {
		return false
	}
	// A server from before NTLMSSP announces one name, the NetBIOS name of
	// its domain, which may be any label of the DNS name the credentials
	// carry (CONTOSO for ad.contoso.com): then it is one of the domain.
	named := slices.DeleteFunc(slices.Clone(serverDomains), func(d string) bool { return d == "" })
	if len(named) == 1 && slices.ContainsFunc(strings.Split(a.Domain, "."), func(label string) bool { return strings.EqualFold(label, named[0]) }) {
		return false
	}
	announced := false
	for _, d := range serverDomains {
		if d == "" {
			continue
		}
		announced = true
		if strings.EqualFold(d, a.Domain) {
			return false
		}
		// CORP given, only corp.local announced (or the reverse)
		if first, _, _ := strings.Cut(d, "."); strings.EqualFold(first, a.Domain) {
			return false
		}
		if first, _, _ := strings.Cut(a.Domain, "."); strings.EqualFold(first, d) {
			return false
		}
	}
	return announced
}

// establishSession logs on and returns the session type the server granted.
//
// With real credentials (AuthUser) the logon runs under guard, and a session
// the server mapped to its Guest account counts as rejected credentials: the
// findings would otherwise carry the wrong identity. A rejection by a host
// outside the credential's scope is marked host-level, so it stops the scan
// only while no logon has succeeded yet. Errors are StageErrors for host.
func establishSession(ctx context.Context, s sessionSetupper, mode AuthMode, guard *AuthGuard, host string, scope accountScope) (string, error) {
	rejected := func(err error) error {
		var stageErr error = &StageError{Stage: StageAuth, Host: host, Err: err}
		if IsCredentialRejection(err) && scope.foreignHost(s.ServerDomains()) {
			stageErr = &hostRejection{err: stageErr}
		}
		return stageErr
	}
	logon := func() error {
		if err := s.SessionSetup(); err != nil {
			var stageErr *StageError
			if errors.As(err, &stageErr) {
				return err
			}
			return rejected(err)
		}
		if mode == AuthUser && s.IsGuestSession() {
			return rejected(ErrGuestFallback)
		}
		if unproven, ok := s.(interface{ unprovenLogon() bool }); ok && mode == AuthUser && unproven.unprovenLogon() {
			return errUnprovenLogon
		}
		return nil
	}

	// a server from before NTLMSSP may take the credentials in a second
	// form, and such servers are logged on to one at a time: see DoEither
	old, _ := s.(otherAnswers)
	var err error
	switch {
	case mode == AuthUser && guard != nil && old != nil && old.answersChallenge():
		err = guard.DoEither(ctx, logon, old.nextAnswer)
	case mode == AuthUser && guard != nil:
		err = guard.Do(ctx, logon)
	default:
		err = logon()
		if err != nil && !errors.Is(err, errUnprovenLogon) && old != nil && old.nextAnswer() {
			err = logon()
		}
		if errors.Is(err, errUnprovenLogon) {
			err = nil
		}
	}
	if err != nil {
		var stageErr *StageError
		if !errors.As(err, &stageErr) {
			err = &StageError{Stage: StageAuth, Host: host, Err: err}
		}
		return "", err
	}
	return sessionTypeOf(s), nil
}

// otherAnswers is a connection whose logon may have more than one form: to
// a server from before NTLMSSP, which wants an answer to its challenge. See
// smb1Conn.nextAnswer.
type otherAnswers interface {
	answersChallenge() bool
	nextAnswer() bool
}

// sessionConn is a negotiated connection that can log on and be closed.
type sessionConn interface {
	sessionSetupper
	Close()
}

// freshSession logs on over a connection that may have waited at the auth
// guard. A connection idle for longer than maxIdle may already have been
// closed by its I/O deadline, so it is replaced by a newly negotiated one
// before the credentials are sent.
type freshSession struct {
	conn    sessionConn
	ready   time.Time     // when conn was negotiated
	maxIdle time.Duration // 0 never re-dials
	redial  func() (sessionConn, error)
	host    string
}

func (f *freshSession) SessionSetup() error {
	if f.maxIdle > 0 && time.Since(f.ready) > f.maxIdle {
		f.conn.Close()
		conn, err := f.redial()
		if err != nil {
			f.conn = nil
			return &StageError{Stage: StageConnect, Host: f.host, Err: err}
		}
		f.conn, f.ready = conn, time.Now()
	}
	return f.conn.SessionSetup()
}

// nextAnswer asks the connection for another form of the logon it refused.
func (f *freshSession) nextAnswer() bool {
	forms, ok := f.conn.(otherAnswers)
	return ok && forms.nextAnswer()
}

func (f *freshSession) answersChallenge() bool {
	forms, ok := f.conn.(otherAnswers)
	return ok && forms.answersChallenge()
}

// unprovenLogon reports a session that shows nothing about the credentials:
// see smb1Conn.unprovenLogon.
func (f *freshSession) unprovenLogon() bool {
	unproven, ok := f.conn.(interface{ unprovenLogon() bool })
	return ok && unproven.unprovenLogon()
}

func (f *freshSession) IsGuestSession() bool { return f.conn != nil && f.conn.IsGuestSession() }
func (f *freshSession) IsNullSession() bool  { return f.conn != nil && f.conn.IsNullSession() }
func (f *freshSession) ServerDomains() []string {
	if f.conn == nil {
		return nil
	}
	return f.conn.ServerDomains()
}

// Close closes the current connection.
func (f *freshSession) Close() {
	if f.conn != nil {
		f.conn.Close()
	}
}

// negotiatedConn is a negotiated connection of either protocol: it logs on
// and then serves the scanner.
type negotiatedConn interface {
	sessionConn
	client() smbClient
}

// smbSession adapts a go-smb connection to sessionConn.
type smbSession struct{ *smb.Connection }

func (s smbSession) client() smbClient { return smb2Client(s) }

func (s smbSession) ServerDomains() []string {
	info := s.GetTargetInfo()
	if info == nil {
		return nil
	}
	return []string{info.NBDomainName, info.DnsDomainName}
}

// sessionTypeOf names the session: the server's guest verdict wins over a
// requested null session.
func sessionTypeOf(s sessionSetupper) string {
	switch {
	case s.IsGuestSession():
		return SessionGuest
	case s.IsNullSession():
		return SessionNull
	default:
		return SessionUser
	}
}
