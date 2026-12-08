package scanner

import (
	"net"
	"os"
	"time"
)

// Options is a struct to store scanner's configuration
type Options struct {
	AESKey             []byte     // --aes-key: Kerberos AES key of the user
	AuthGuard          *AuthGuard // --max-auth-failures
	CustomResolver     net.IP     // --resolver
	DCHostname         string
	Dialer             *Dialer     // --proxy, --timeout, --io-timeout
	Domain             string      // part of --username
	Depth              int         // --depth
	Discovery          SweepConfig // --disable-discovery, --discovery-threads, --connect-timeout
	DomainController   net.IP
	Exclude            []string   // --exclude
	ExcludeHosts       *TargetSet // --exclude-hosts
	FileTXT            *os.File
	FileCSV            *os.File // --output-csv
	FileJSON           *os.File // --output-json
	FileUNC            *os.File // --output-unc
	FileRelay          *os.File // --output-relay-list
	FileXML            *os.File
	FollowLinks        bool          // unless --disable-follow-links
	Forest             bool          // --forest (hunt only)
	IncludeDisabled    bool          // --include-disabled (hunt)
	ActiveWithin       time.Duration // --active-within (hunt): computers that logged on within
	Hash               string        // --hashes
	HashBytes          []byte        // --hashes
	IOTimeout          time.Duration // --io-timeout
	Kerberos           bool
	List               bool                                    // --list
	MaxFiles           int                                     // --max-files
	MaxConnsPerHost    int                                     // --max-conns-per-host: connections that list one host's shares
	Matrix             []Identity                              // matrix: the identities tested on every host
	OnNegotiated       func(host string, signingRequired bool) // told after each SMB negotiation (--output-relay-list)
	LocalAuth          bool                                    // --local-auth
	Mode               AuthMode
	NullSession        bool
	OutputJSONFileName string
	OutputHTML         bool // --output-html
	OutputHTMLFileName string
	Password           string         // --password
	Progress           bool           // draw a progress line: stderr is a terminal, no --quiet or --debug
	Recurse            bool           // --recurse
	Resume             *ResumeState   // --resume: what the interrupted scan finished
	SmbPort            int            // --smb-port
	Timeout            time.Duration  // --timeout
	Username           string         // part of --username
	WriteCheck         WriteCheckMode // --write-check
	Sink               Sink           // where results go; built by StartOutputs

	// netbiosPort is the port of the NetBIOS session service when it is not
	// 139: a test's
	netbiosPort int
}

// sessionServicePort is the port of the hosts' NetBIOS session service.
func (o *Options) sessionServicePort() int {
	if o.netbiosPort != 0 {
		return o.netbiosPort
	}
	return netbiosSessionPort
}

// sessionPort is the port of the NetBIOS session service as the second place
// to look for a host that does not answer on --smb-port, or 0 when there is
// none: the scan looks on port 445, the port of SMB, and not when
// --smb-port is the session port itself or a port of somebody's own choice.
func (o *Options) sessionPort() int {
	switch {
	case o.netbiosPort != 0 && o.SmbPort != o.netbiosPort:
		return o.netbiosPort
	case o.netbiosPort == 0 && o.SmbPort == 445:
		return netbiosSessionPort
	}
	return 0
}

// portOf is the port host is scanned on: --smb-port, or the session port for
// a host that was found to answer there only (see Dialer.found).
func (o *Options) portOf(host DNHost) int {
	if o.Dialer.place(host.Address()) == placeSessionPort {
		return o.sessionServicePort()
	}
	return o.SmbPort
}

// overSession reports that the service on port is reached by a NetBIOS
// session.
func (o *Options) overSession(port int) bool {
	return port == o.sessionServicePort()
}
