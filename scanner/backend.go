package scanner

import (
	"github.com/jfjallid/go-smb/dcerpc"
	"github.com/jfjallid/go-smb/dcerpc/smbtransport"
	"github.com/jfjallid/go-smb/smb"
)

// smbClient is a logged-on SMB connection as the scanner uses it, whichever
// protocol version carries it: go-smb for SMB 2 and 3, the SMB1 client for
// servers that speak nothing newer. Shares are connected one at a time.
type smbClient interface {
	Close()
	// Dialect names the negotiated dialect: 1.0, 2.0.2, 2.1, 3.0, 3.0.2 or
	// 3.1.1, or "" when unknown.
	Dialect() string
	// TargetInfo is what the server said about itself, in its NTLM
	// challenge or otherwise; nil when it said nothing.
	TargetInfo() *smb.TargetInfo
	TreeConnect(share string) error
	TreeDisconnect(share string) error
	// OpenPipe opens a named pipe of a connected IPC$ share for RPC.
	OpenPipe(share, name string) (rpcPipe, error)
	// ListDirectory lists dir of a connected share; "" is the share root.
	ListDirectory(share, dir, pattern string) ([]smb.SharedFile, error)
	// OpenRoot opens the root directory of a connected share with the access
	// mask and closes it again; an error means the access is not granted.
	OpenRoot(share string, access uint32) error
	PutFile(share, path string, offset uint64, callback func([]byte) (int, error)) error
	DeleteFile(share, path string) error
}

// connectionGone reports whether c says of itself that its connection to
// the server is lost. From then on its every answer is an error, which is
// no finding about a share or a directory. Only an SMB1 connection says so:
// go-smb gives no such word, and a lost SMB 2/3 connection shows as errors.
func connectionGone(c any) bool {
	g, ok := c.(interface{ gone() bool })
	return ok && g.gone()
}

// rpcPipe is an open named pipe that carries DCE/RPC.
type rpcPipe interface {
	dcerpc.DCERPCTransport
	Close() error
}

// smb2Client adapts a go-smb connection, which speaks SMB 2 and 3.
type smb2Client struct{ *smb.Connection }

func (c smb2Client) Dialect() string { return dialectLabel(c.Connection.Dialect()) }

// dialectLabel names a negotiated SMB2 dialect: 2.0.2, 2.1, 3.0, 3.0.2 or
// 3.1.1, or "" when unknown.
func dialectLabel(d uint16) string {
	switch d {
	case smb.DialectSmb_2_0_2, smb.DialectSmb_2_1, smb.DialectSmb_3_0, smb.DialectSmb_3_0_2, smb.DialectSmb_3_1_1:
		return smb.DialectString(d)
	}
	return ""
}

func (c smb2Client) TargetInfo() *smb.TargetInfo { return c.GetTargetInfo() }

func (c smb2Client) OpenPipe(share, name string) (rpcPipe, error) {
	f, err := c.OpenFile(share, name)
	if err != nil {
		return nil, err
	}
	transport, err := smbtransport.NewSMBTransport(f)
	if err != nil {
		logCloseError("failed to close "+name+" pipe", f.CloseFile())
		return nil, err
	}
	return smb2Pipe{SMBTransport: transport, file: f}, nil
}

type smb2Pipe struct {
	*smbtransport.SMBTransport
	file *smb.File
}

func (p smb2Pipe) Close() error { return p.file.CloseFile() }

func (c smb2Client) OpenRoot(share string, access uint32) error {
	opts := smb.NewCreateReqOpts()
	opts.DesiredAccess = access
	opts.ShareAccess = smb.FileShareRead | smb.FileShareWrite | smb.FileShareDelete
	opts.CreateDisp = smb.FileOpen
	opts.CreateOpts = smb.FileDirectoryFile
	f, err := c.OpenFileExt(share, "", opts)
	if err != nil {
		return err
	}
	logCloseError("failed to close share root of "+share, f.CloseFile())
	return nil
}
