package scanner

import (
	"fmt"
	"testing"
)

func TestSprintHostLine(t *testing.T) {
	adminTrue, adminFalse := true, false
	tests := []struct {
		name string
		host Host
		want string
	}{
		{
			name: "all facts",
			host: Host{IP: "10.0.0.1", Version: "SMB2", Hostname: "DC01", Domain: "test.local", Signing: true, Session: "user", Admin: &adminTrue},
			want: "[+] 10.0.0.1: SMB2 (name:DC01) (domain:test.local) (signing:true) (session:user) (admin:true)",
		},
		{
			name: "guest session, not admin",
			host: Host{IP: "192.168.1.5", Version: "SMB3", Hostname: "SRV01", Domain: "corp.local", Session: "guest", Admin: &adminFalse},
			want: "[+] 192.168.1.5: SMB3 (name:SRV01) (domain:corp.local) (signing:false) (session:guest) (admin:false)",
		},
		{
			name: "unknown dialect, session and admin status omitted",
			host: Host{IP: "192.168.1.6", Version: "SMB3", Hostname: "SRV02", Domain: "corp.local"},
			want: "[+] 192.168.1.6: SMB3 (name:SRV02) (domain:corp.local) (signing:false)",
		},
		{
			name: "negotiated dialect",
			host: Host{IP: "10.0.0.5", Version: "Windows Server 2022", Hostname: "FS01", Domain: "corp.local", Dialect: "3.1.1", Session: "user"},
			want: "[+] 10.0.0.5: Windows Server 2022 (name:FS01) (domain:corp.local) (signing:false) (dialect:3.1.1) (session:user)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SprintHostLine(tt.host); got != tt.want {
				t.Fatalf("SprintHostLine() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSprintHost(t *testing.T) {
	h := Host{IP: "10.0.0.1", Shares: []Share{
		{ShareName: "Data", Description: "User data", ReadPermission: true, WritePermission: true, WriteAccess: "WRITE (SUBDIR)"},
		{ShareName: "Locked", Description: "No access"},
	}}
	// the permissions column widens from 16 to fit "READ,WRITE (SUBDIR)" (19 characters)
	const row = "%-16s %-19s %-16s\n"
	want := "\n" +
		fmt.Sprintf(row, "Share", "Permissions", "Description") +
		fmt.Sprintf(row, "-----", "-----------", "----------") +
		fmt.Sprintf(row, "Data", "READ,WRITE (SUBDIR)", "User data") +
		fmt.Sprintf(row, "Locked", "", "No access") + "\n"
	if got := SprintHost(h); got != want {
		t.Errorf("SprintHost:\n%q\nwant\n%q", got, want)
	}
}
