package scanner

// SMB over a NetBIOS session, on TCP port 139: the only way to the servers
// from before Windows 2000 and Samba 3, which do not listen on port 445, and
// to a newer one where a filter closes 445 and leaves 139.
//
// A NetBIOS session is a TCP connection on which the client has first asked
// for the server by name (RFC 1002, 4.3). After that it carries SMB messages
// behind the same four-byte length as a connection to port 445, which is why
// both SMB clients of the scanner run over it as it is.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	// netbiosSessionPort is the port of the NetBIOS session service
	netbiosSessionPort = 139
	// netbiosNamePort is the port of the NetBIOS name service, for datagrams
	netbiosNamePort = 137
	// wildcardName is the name Windows NT 4 introduced for callers that do
	// not know the server's: Windows up to Server 2003 answers to it, Samba
	// and what was built on it to any name. Windows from Vista on does not.
	wildcardName = "*SMBSERVER"
)

// The packets of the session service (RFC 1002, 4.3.1).
const (
	sessionMessage   = 0x00
	sessionRequest   = 0x81
	sessionPositive  = 0x82
	sessionNegative  = 0x83
	sessionRetarget  = 0x84
	sessionKeepAlive = 0x85
)

// netbiosName encodes a name for a NetBIOS packet (RFC 1001, 14.1): sixteen
// bytes, the name in upper case padded with spaces and then its suffix, each
// byte written as two letters.
func netbiosName(name string, suffix byte) []byte {
	raw := []byte("               ") // fifteen spaces
	copy(raw, strings.ToUpper(name))
	return encodeNetBIOS(append(raw, suffix))
}

func encodeNetBIOS(raw []byte) []byte {
	encoded := []byte{0x20}
	for _, b := range raw {
		encoded = append(encoded, 'A'+b>>4, 'A'+b&0x0f)
	}
	return append(encoded, 0)
}

// wildcardQueryName is the name a node status request asks for: an asterisk
// and fifteen zero bytes, which every host answers to.
func wildcardQueryName() []byte {
	return encodeNetBIOS(append([]byte{'*'}, make([]byte, 15)...))
}

// sessionNames lists the names a session request to host may call it by,
// the likeliest first: the name the target was given or found by (its first
// label is the NetBIOS name unless somebody took pains), then the wildcard.
func sessionNames(host DNHost) []string {
	var names []string
	label, _, _ := strings.Cut(host.Hostname, ".")
	label = strings.ToUpper(label)
	if len(label) > 15 {
		label = label[:15]
	}
	if label != "" && isASCII(label) && !strings.Contains(label, "*") && net.ParseIP(host.Hostname) == nil {
		names = append(names, label)
	}
	return append(names, wildcardName)
}

// sessionRefusal is a server's "no" to a session request (RFC 1002, 4.3.4).
type sessionRefusal struct {
	called string
	code   byte
}

func (e *sessionRefusal) Error() string {
	reason, known := map[byte]string{
		0x80: "not listening on the called name",
		0x81: "not listening for the calling name",
		0x82: "called name not present",
		0x83: "called name present, but insufficient resources",
		0x8f: "unspecified error",
	}[e.code]
	if !known {
		reason = fmt.Sprintf("error 0x%02x", e.code)
	}
	return fmt.Sprintf("the server refused a NetBIOS session as %s: %s", e.called, reason)
}

// wrongName reports that the server knows itself by another name: a session
// under that one may be had.
func (e *sessionRefusal) wrongName() bool { return e.code == 0x80 || e.code == 0x82 }

// requestSession asks the server on conn for a session under the name
// called, as the workstation calling.
func requestSession(conn net.Conn, called, calling string) error {
	names := append(netbiosName(called, 0x20), netbiosName(calling, 0x00)...)
	if _, err := conn.Write(append([]byte{sessionRequest, 0, 0, byte(len(names))}, names...)); err != nil {
		return fmt.Errorf("sending the NetBIOS session request: %w", err)
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return fmt.Errorf("no answer to the NetBIOS session request: %w", err)
	}
	// none of the answers is longer than six bytes
	body := make([]byte, min(int(header[2])<<8|int(header[3]), 16))
	if _, err := io.ReadFull(conn, body); err != nil {
		return fmt.Errorf("the answer to the NetBIOS session request is cut off: %w", err)
	}
	switch header[0] {
	case sessionPositive:
		if header[1]|header[2]|header[3] != 0 {
			// what follows could not be told from the first SMB message
			return errors.New("the server's answer to the NetBIOS session request is not one: a positive response has no content")
		}
		return nil
	case sessionNegative:
		refusal := &sessionRefusal{called: called, code: 0x8f}
		if len(body) > 0 {
			refusal.code = body[0]
		}
		return refusal
	case sessionRetarget:
		// to an address of the server's choosing, with the credentials of
		// the scan: not followed
		return errors.New("the server sends its NetBIOS sessions to another address, which is not followed")
	}
	return fmt.Errorf("the server answered the NetBIOS session request with a packet of type 0x%02x", header[0])
}

// sessionNameError reports a session service that took none of the names.
type sessionNameError struct {
	tried   []string
	proxied bool
}

func (e *sessionNameError) Error() string {
	msg := fmt.Sprintf("the NetBIOS session service refuses a session as %s: it takes one under the server's NetBIOS name only, as Windows does since Vista; give the target by its host name, or scan with hunt, which knows the names",
		strings.Join(e.tried, " or "))
	if e.proxied {
		msg += " (the server's name service cannot be asked through a proxy)"
	}
	return msg
}

// netbiosConn is a NetBIOS session as an SMB client reads it: a stream of
// session messages. Keep-alive packets, which a server may send between
// messages, are dropped: they are not SMB, and a client would read their
// type as part of a length.
//
// Writes pass through: the four-byte length the SMB clients write is the
// header of a session message.
//
// RFC 1002 gives a session message 17 bits of length. SMB servers read and
// write 24 on this port as on port 445, and a current one sends answers
// longer than 128 KiB here, so 24 are read.
type netbiosConn struct {
	net.Conn
	header  [4]byte
	pending []byte // of header, not yet handed out
	body    int    // of the current message, still to come
}

func (c *netbiosConn) Read(b []byte) (int, error) {
	for {
		if len(c.pending) > 0 {
			n := copy(b, c.pending)
			c.pending = c.pending[n:]
			return n, nil
		}
		if c.body > 0 {
			n, err := c.Conn.Read(b[:min(len(b), c.body)])
			c.body -= n
			return n, err
		}
		if len(b) == 0 {
			return 0, nil
		}
		// between two messages
		if _, err := io.ReadFull(c.Conn, c.header[:]); err != nil {
			return 0, err
		}
		switch c.header[0] {
		case sessionKeepAlive:
		case sessionMessage:
			c.body = int(c.header[1])<<16 | int(c.header[2])<<8 | int(c.header[3])
			c.pending = c.header[:]
		default:
			return 0, fmt.Errorf("NetBIOS session packet of type 0x%02x in place of a message", c.header[0])
		}
	}
}

// workstationName makes up the name a scan calls itself in its session
// requests: one that looks like the name Windows gives a computer, and not
// the name of the machine the scan runs on.
func workstationName() string {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	random := make([]byte, 11)
	_, _ = rand.Read(random) // never fails (crypto/rand)
	name := []byte("WIN-")
	for _, b := range random {
		name = append(name, letters[int(b)%len(letters)])
	}
	return string(name)
}

// nodeStatusName asks host's NetBIOS name service for the name its file
// service answers to (a node status request, RFC 1002, 4.2.17): one
// datagram, and one in answer.
func nodeStatusName(ctx context.Context, host string, port int, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	id := make([]byte, 2)
	_, _ = rand.Read(id)
	// one question, for the status of the wildcard name
	query := append(append(bytes.Clone(id), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0), wildcardQueryName()...)
	query = append(query, 0, 0x21, 0, 1)
	if _, err := conn.Write(query); err != nil {
		return "", err
	}
	answer := make([]byte, 1500)
	n, err := conn.Read(answer)
	if err != nil {
		return "", err
	}
	return readNodeStatus(answer[:n], id)
}

// readNodeStatus returns the name of the file service in the answer to the
// node status request id: the unique name with the suffix 0x20.
func readNodeStatus(data, id []byte) (string, error) {
	malformed := errors.New("not an answer to the node status request")
	if len(data) < 12 || !bytes.Equal(data[:2], id) || data[2]&0x80 == 0 || binary.BigEndian.Uint16(data[6:]) == 0 {
		return "", malformed
	}
	// the name the answer is for: a pointer, or labels up to an empty one
	offset := 12
	for {
		if offset >= len(data) {
			return "", malformed
		}
		length := int(data[offset])
		if length&0xc0 == 0xc0 {
			offset += 2
			break
		}
		offset += 1 + length
		if length == 0 {
			break
		}
	}
	// type, class, time to live, and the length of what follows
	if len(data) < offset+10 || binary.BigEndian.Uint16(data[offset:]) != 0x21 {
		return "", malformed
	}
	table := data[offset+10:]
	if n := int(binary.BigEndian.Uint16(data[offset+8:])); n == 0 || len(table) < n {
		return "", malformed
	} else {
		table = table[:n]
	}
	// a count, then per name fifteen characters, the suffix, the flags
	count := int(table[0])
	if len(table) < 1+count*18 {
		return "", malformed
	}
	for i := range count {
		entry := table[1+i*18:]
		name := strings.TrimRight(string(entry[:15]), " \x00")
		const group = 0x8000
		if entry[15] == 0x20 && binary.BigEndian.Uint16(entry[16:])&group == 0 && name != "" && isASCII(name) {
			return name, nil
		}
	}
	return "", errors.New("the host has registered no name for a file service")
}
