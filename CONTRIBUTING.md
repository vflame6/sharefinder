# Contributing to sharefinder

Thanks for helping. Bug reports, ideas and pull requests are all welcome.

## Development

sharefinder needs the Go version in `go.mod` or newer.

```shell
go build -o sharefinder .
```

Before you open a pull request, run what CI runs:

```shell
test -z "$(gofmt -l .)"
go vet ./...
go test -race -cover ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

Keep changes focused, add a test for every bug you fix and every feature you
add, and add a line to the `[Unreleased]` section of `CHANGELOG.md`.

### Testing against a server

Unit tests do not need a network. For manual checks a Samba container is the
quickest target, for example with `map to guest = bad user`, a writable share,
a read-only guest share and a share containing a symlink loop. Windows behaves
differently in several places (ACLs, guest mapping, Kerberos), so changes in
those areas also need a check against a Windows domain.

Samba speaks SMB1 only with `server min protocol = NT1` and
`server max protocol = NT1`. Old servers behave differently from current
ones in the logon, so changes there need a check against one: the images
`debian/eol:etch` and `debian/eol:squeeze` still install Samba 3.0.24 and
3.5.6. Their logons from before NTLMSSP are switched on with
`encrypt passwords = no` (the password in clear text), `use spnego = no`
(a challenge without NTLMSSP) and `security = share` (no accounts);
`nt status support = no` makes the server answer in DOS error codes, and
`server signing = mandatory` makes it require signing. `samba-tool domain
provision` with the two protocol options gives a domain controller for
Kerberos over SMB1.

A server with `use spnego = no` takes every form of answer to its challenge.
`ntlm auth = no` with `lanman auth = no` leaves it the NTLMv2 and LMv2
answers, and `ntlm auth = no` with `lanman auth = yes` the LM answer in
place of the NTLM one. No setting makes Samba 3 refuse NTLMv2; a server
that knows the older answers only is Samba 2.2 (`debian/eol:woody`, for
`linux/386`), which also listens on port 139 and nowhere else. Its `dpkg`
cannot read the directories of a current image file system: fetch the
packages to a tmpfs with `apt-get install -d samba` and unpack each with
`dpkg-deb -x`, and keep the shares on a tmpfs too, as `smbd` lists
directories the same way.

A current Windows Server speaks SMB1, and nothing else, after
`Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` (which
restarts it) and `Set-SmbServerConfiguration -EnableSMB1Protocol $true
-EnableSMB2Protocol $false`; `-RequireSecuritySignature $true` makes it
require signing. That is a member server's job, not a domain controller's,
whose clients need SMB 2 for SYSVOL. `-EnableSMB2Protocol $true` brings the
newer protocols back without a restart.

Port 139 is tried only as port 139: a test server has to be reachable there,
on an address where nothing listens on 445 (`smb ports = 139`, published as
`127.0.0.1:139`). Samba answers to any name in the session request; Windows
since Vista answers to its own, so the checks against a Windows lab run with
`--smb-port 139` through `hunt` or against host names.

## Release checklist

1. CI is green on `main`.
2. Run the Windows lab checks against a test domain (for example GOAD):
   - `hunt` with a password, with `--hashes` and with `-k`, also `--forest`.
   - LDAP: LDAPS, StartTLS, and plain LDAP with an NTLM bind.
   - Kerberos `auth -k` against a host name, and a wrong password stops after
     one failed pre-authentication.
   - `guest` and `null` against hosts with Guest enabled and disabled.
   - `--write-check mask` and `--write-check file` report the same shares on
     shares with Windows ACLs.
   - SMB1: `auth`, `guest`, `null`, `matrix` and `hunt -k` against a host
     that speaks nothing newer: a Windows Server 2003 or XP if the lab has
     one, else a member server switched to SMB1 as described above, with
     and without required signing.
   - Port 139: `hunt --smb-port 139` gives the records of the scan on 445.
3. Move the `[Unreleased]` entries of `CHANGELOG.md` to a new version section
   with the release date.
4. Tag the release (`git tag vX.Y.Z && git push origin vX.Y.Z`). The release
   workflow builds the binaries and the container image and takes the release
   notes from `CHANGELOG.md`.

The release is configured in `.github/goreleaser.yaml`. GoReleaser does not
look there by itself, and without a configuration it uses its defaults rather
than fail, so name the file: `goreleaser check --config .github/goreleaser.yaml`,
or `goreleaser release --snapshot --clean --config .github/goreleaser.yaml` to
build everything, images included, without publishing.
