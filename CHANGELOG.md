# Changelog

All notable changes to sharefinder are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Release notes on GitHub are taken
from the section of the released version.

## [Unreleased]

## [1.6.0] - 2026-12-08

### Added

- SMB1. A host that does not negotiate SMB 2 or 3 is scanned over SMB1, with
  nothing to switch on: Windows before Vista and Server 2008, Samba 3, and
  the NAS systems built on them. Such a host gives the same results as any
  other and shows `dialect:1.0`; its operating system is the name it gives
  itself, such as "Windows Server 2003 3790 Service Pack 2", and it is in the
  relay list when it takes NTLM logons and does not require signing. NTLM
  with a password or hash, Kerberos with a password, hash, AES key or ticket
  cache, null and guest sessions, message signing where the server requires
  it, `--proxy`, `matrix`, both write checks and `--max-auth-failures` work
  as over SMB 2 and 3. The protocol engine is the smb_v10 client of
  [Manticore](https://github.com/TheManticoreProject/Manticore); go-smb
  still carries SMB 2 and 3, and its NTLM and Kerberos code logs on over
  SMB1 too.
  - The shares of an SMB1 host are listed over the connection they were
    checked on, whatever `--max-conns-per-host` allows: servers of that age
    take few sessions. (`matrix` holds one connection for each identity, as
    on every host.)
  - A server from before NTLMSSP (Windows NT 4, Samba 2, or a Samba 3 set
    up like them) that sends a challenge gets an answer to it: first the
    NTLMv2 answer with its LMv2 companion. Such a server does not say which
    form it takes, and to one it does not know it says "logon failure", as
    it does to a wrong password, or lets the user in as Guest. So after
    that the NTLM answer follows, once, with the LM answer when the
    password has one (up to 14 ASCII characters). These two can be cracked,
    and a warning names the host that gets them.
    - A wrong password is refused twice by such a server, and both refusals
      count towards `--max-auth-failures`. With a limit of 1 the second form
      is not sent, and a server that knows only the older answers is not
      logged on to: the message of the limit says that a form was left
      unsent and which limit sends it.
    - A refusal that the same server takes back by accepting the second
      form is not counted: the logon that followed has reset the account's
      count of bad passwords.
    - Such servers are logged on to one at a time, whatever `--threads` and
      `--max-auth-failures` say: several that ask the same keeper of
      accounts, refused side by side, would lock an account out with the
      right password.
    - A server that names another domain than the account's in its
      negotiation keeps accounts of its own: once the credentials have
      worked elsewhere, its refusal is not counted, as with every such
      host.
    - `matrix` starts the next account on a host with the form the host
      took. A hash (`-H`) answers in both forms, without the LM answer.
      `-k` is not answered with NTLM.
  - A server from before NTLMSSP that wants the password itself gets it, in
    clear text, and a warning names the host. A user name or password with
    characters beyond ASCII is not sent that way. `null` and `guest` work
    on both kinds. A server with share-level security, which has no
    accounts, is scanned by `null` and `guest` for what it shares without a
    password.
  - A Kerberos ticket that is larger than one message of the server (4356
    bytes on Windows XP) cannot be presented; the logon says so.
  - When an SMB1 connection is lost in the middle of a host, a warning
    names the host, and the shares that were not checked or listed yet are
    left out of the results or marked as not listed: `--resume` takes them
    up again.
  - Samba 3.0 does not say when it gives an account it does not know a guest
    session, so in an `auth` scan of such a server an unknown account shows
    as a user session. A `guest` scan takes its session for the guest's
    whatever the server says.
  - For `--max-auth-failures` an SMB1 logon shows the credentials to be
    right when the server names itself Windows, which says when a session
    is its guest's, or has signed with the session key, which a server does
    where it requires signing. Any other SMB1 session may be such a guest
    session: it is no rejected logon, and it does not end the time in which
    logons are sent one at a time. A scan of nothing but such servers logs
    on one host after the other, and after it has got in somewhere still
    counts the refusals of hosts that keep accounts of their own.
  - `--write-check mask` reports the read-only shares of Samba 2 and 3 as
    writable: those servers grant the open the check asks for and refuse
    only the write itself. The default `file` check is right there.
  - A host that accepts the connection and answers nothing is waited for
    twice, once for SMB 2 and 3 and once for SMB1.

- Port 139. A host that does not answer on port 445 is looked for on port
  139, the NetBIOS session service, and scanned there, over SMB 2 and 3 or
  over SMB1. Servers from before Windows 2000 and Samba 3 listen nowhere
  else, and a filter may close 445 and leave 139 open. Such a host shows
  `(port:139)`, has `port` in its JSONL and XML records, and is in the relay
  list as `smb://ADDRESS:139`. A host that has answered on 445 is scanned
  there and is not looked for on 139, whatever becomes of its connections
  later. `--smb-port 139` scans every target there; with any other
  `--smb-port` only that port is tried.
  - The sweep asks port 139 when 445 has refused, or has not answered within
    half of `--connect-timeout`, and then waits for both at once. An address
    where nothing answers costs no more than one `--connect-timeout`, as
    before, and two connection attempts in place of one; a host that is
    slower than half of that time on 445 sees one connection to 139 that is
    closed again; one that refuses 445 and says nothing on 139 is now waited
    for. With `--disable-discovery` the first connection to a host tries the
    ports one after the other.
  - A session on port 139 starts with a request that calls the server by its
    NetBIOS name. Samba and Windows up to Server 2003 answer to
    `*SMBSERVER`; Windows since Vista answers to its own name only. The scan
    asks for the name the target was given by or `hunt` found (its first
    label), then for `*SMBSERVER`, then for the name the host's name service
    gives: one datagram to port 137, which does not go through `--proxy`. A
    target given by address that takes none of them is reported, with what
    would get the scan in. In its requests the scan calls itself by a
    made-up workstation name (`WIN-` and eleven characters).
  - Windows has no SMB encryption on port 139 and does not answer a request
    that arrives encrypted. There the scan encrypts nothing, and a share
    (or a server) that requires encryption shows as not accessible.

### Changed

- `hunt` binds to plain LDAP, when LDAPS and StartTLS both fail, with NTLM
  first and, when the server refuses that bind for another reason than the
  credentials (NTLM is restricted, or the account may not use it), with a
  simple bind, which sends the password in clear text. A warning says so. A
  rejected password is not sent a second time, and no simple bind is tried
  on a server that wants the bind signed or encrypted, which refuses it too.
- A scan no longer ends when the scan of one host, or the listing of one
  share, hits a bug in sharefinder or in a protocol library: the place is
  reported with the error and the scan goes on.
- The binaries are about 3.5 MB larger.

### Removed

- `--allow-plaintext-ldap` (`hunt`): the bind it allowed is tried without
  being asked for.

### Fixed

- A scan that `--max-auth-failures` stopped on its last logon could end as
  if nothing had happened, with exit status 0.
- The file write check reported "write probe file ... may remain" for a
  share on a medium that cannot be written to, such as a CD drive, where
  nothing was created.

## [1.5.3] - 2026-12-07

### Changed

- The HTML report is about 260 kB smaller: its Bootstrap Icons font holds
  the five icons the report shows instead of about 2,000, and the DataTables
  file-size plug-in, which the report did not use, is gone.
- The shares tables of the HTML report have one Write column instead of
  Write and Write access: it says Yes or No, or names the part of write
  access that was granted (`WRITE (SUBDIR)`, `WRITE (ACL)`).
- The container image no longer installs `bind-tools` and `ca-certificates`,
  which sharefinder does not use, and is 12 MB smaller.
- `auth` and `hunt` say that `--hashes` is not hex when it is not, instead
  of printing the decoder's error alone.
- One `Dockerfile` builds both the image from source and the published
  image; it names what it copies, so `.dockerignore` is gone and nothing else
  in the directory, such as scan results, enters a build. `docker build`
  needs BuildKit, the default builder since Docker 23. The GoReleaser
  configuration is `.github/goreleaser.yaml`.

### Removed

- Functions, fields and types of the `scanner`, `cmd` and `logger` Go
  packages that nothing used any more, among them `scanner.SprintFiles`,
  `scanner.SprintShares`, `scanner.ParseSharefinderRun` and `logger.Infof`;
  `scanner.CreateOutputFile` and `scanner.WriteXMLHeader` replace the
  `scanner.OutputWriter` type. The command line is unchanged.

### Fixed

- `null --help` described its target as "IP range of filename".

## [1.5.2] - 2026-11-26

### Changed

- The HTML report's By host section shows each listed share as a tree:
  folders nest under the share and under each other, with a guide line per
  level, and files sit in their folder. Each folder shows how many files are
  below it, their size and their tags, so a tagged file is found without
  opening every folder; a followed link opens like a folder. A scan of up to
  2,000 entries opens expanded; a larger one draws a folder when it is
  opened, 1,000 entries at a time, so a share's listing is no longer cut at
  5,000 entries. Expand all and Collapse all work per share.
- In that tree, an entry the scan types as a link but which has a size,
  such as a deduplicated or cloud-tiered file (the scan types every reparse
  point as a link), is shown and counted as a file.
- CI runs for pull requests only, on Linux and Windows; the release targets,
  macOS among them, are cross-compiled instead of built on a macOS runner.

## [1.5.1] - 2026-11-26

### Changed

- `--output-html NAME` replaces `--html`: the report is named like every
  other output and needs no `--output-json` or `--output-xml`. `--html` is
  removed. `sharefinder report` takes `--output-html` too.
- `--recurse` descends into directory symlinks and junctions again, so the
  domain folder in SYSVOL, a junction, is listed with its policies and
  scripts. `--disable-follow-links` skips them; `--follow-links` is removed.
  The JSONL scan record says whether links were followed (`follow_links`).
- `--depth` counts the levels listed, the share root being 1, and `0`, the
  default, lists every level: `--depth 5` meant 5 levels below the root, and
  5 was the default. A directory that lists exactly what a directory above
  it listed, which a link back up the tree does, is not listed again, so the
  walk ends without a depth limit; the scan warns when it cuts such a loop.
- The discovery sweep runs 64 probes at a time with a 2 s timeout
  (`--discovery-threads`, `--connect-timeout`), through `--proxy` too; it ran
  500 at a time with 1 s, and 50 with `--timeout` through `--proxy`.
  `--disable-discovery` replaces `--no-discovery`.
- `--max-auth-failures` is 0 by default: logons go to every target at once
  and a wrong password reaches all of them, which can lock the account out.
  `--max-auth-failures 1`, the default until now, sends logons one at a time
  until one succeeds and stops the scan at the first rejected logon.
- `hunt --resolver` says in its help what it does: the DNS server that
  resolves the computer names, the DC by default.

### Fixed

- The HTML report of 1.5.0 lost what earlier reports showed for each host:
  its details, its shares and the listing of each share, directory by
  directory. It is back, under "By host". A listing is drawn when it is
  opened (at once in a small scan) and shows at most 5,000 entries, so large
  scans stay fast; the Files table has every file. A listing says when it
  holds links and junctions that were not followed.
- `--resume` warned of a different command when the scan used
  `--output-relay-list`.
- `hunt --help` showed `--active-within=90d`, which reads as a default: there
  is none, and without `--active-within` every computer is scanned. The help
  now shows `--active-within=DURATION` and says so.

## [1.5.0] - 2026-11-26

### Added

- `--output-json` writes JSONL: one `scan`, `host`, `share`, `file` or `end`
  record per line, flushed as results arrive, so a killed scan keeps what it
  found. Every record carries the scan id, the identity and a `//host/share`
  UNC path, and file records carry tags (`config`, `script`, `secret`,
  `database`, `backup`).
- `--output-csv` writes one row per share for client deliverables; cells a
  spreadsheet would run as a formula are prefixed with `'`.
- `--output-unc` writes `//host/share` for each readable disk share, for
  content scanners. `--output-all` now also writes JSONL, CSV and the UNC list.
- `sharefinder report scan.jsonl` writes the HTML report of a JSONL scan, also
  of one that was cut short. The report keeps the scan as JSON and renders it
  with DataTables, so a million-file listing opens in a few seconds; every
  name is shown as text.
- `sharefinder diff old.jsonl new.jsonl` lists new shares, removed shares and
  permission changes.
- A progress line on stderr when it is a terminal: elapsed time, targets done
  and total, reachable hosts, shares and files.
- A closing summary: `Summary: 254 targets, 12 reachable, 10 authenticated,
  2 failed`.
- `--force` to overwrite existing output files.
- A discovery sweep: a TCP probe of the SMB port, 500 at a time with a 1 s
  timeout, so only hosts that answer wait for an SMB worker. 40 silent targets
  at `--timeout 2s` took 8 s and now take 1 s. `--discovery-threads`,
  `--connect-timeout` and `--no-discovery` control it; through `--proxy` it
  runs 50 at a time with the `--timeout`.
- `--max-conns-per-host` (default 2) lists the shares of one host over several
  connections, within `--threads`.
- `--resume scan.jsonl` continues an interrupted `--output-json` scan: finished
  hosts are not contacted again and finished shares are neither checked nor
  listed again.
- `sharefinder matrix`: a null session, a guest session and every given
  account are tested on each host in one pass, printed as one row per share
  (`DATA  null:R  guest:R  tester:RW`). Each account has its own lockout guard.
- `--aes-key` for Kerberos (SMB and LDAP), a password prompt when `-p` is not
  given, and the `SHAREFINDER_PASSWORD` environment variable. Without a
  password and without a terminal, sharefinder stops instead of trying an
  empty password (`-p ''` tests one on purpose).
- The negotiated SMB dialect is reported (host line, JSONL, XML, HTML), and
  `--output-relay-list` writes the hosts that do not require signing, taken
  from the negotiation, also when the logon is refused.
- `hunt` skips disabled computer accounts (`--include-disabled` keeps them),
  takes `--active-within 90d`, adds the servers DFS links point to within the
  hunted domains (others are named and skipped), shows the operating system
  recorded in AD, and `--ldap-only` lists the computers without scanning them.
- The HTML report shows the identity of each host and share row, which a
  matrix scan records per identity.
- Homebrew: the repository is its own tap
  (`brew tap vflame6/sharefinder https://github.com/vflame6/sharefinder`); each
  release commits the updated cask to `Casks/`.
- Debian packaging in `debian/`, with the Go modules vendored into the orig
  tarball and a manual page generated from the help.

### Changed

- Results go to stdout; the banner, warnings, errors, progress and summary go
  to stderr.
- Failures are labelled by stage: connection, authentication or enumeration.
  Unreachable hosts are shown only with `--debug`.
- Results are streamed to the outputs as they are found instead of being held
  in memory until a host is done; memory stays flat on huge listings.
- `--html` renders from JSONL and no longer needs `--output-xml`; the report is
  named after `--output-json` or `--output-xml`. HTML is no longer rendered
  from XML.
- `-o plain.txt` writes `plain.txt` (not `plain.txt.txt`), and existing output
  files are not overwritten without `--force`.
- UNC paths name a host by the name it was scanned by, else by its IP address,
  never by the DNS name the server reports for itself.
- Host and share names, remarks and file names with control characters are
  escaped in the console output.
- `hunt` resolves computer names 32 at a time and scans each host as soon as
  its name resolves; computers without a DNS record are counted in a warning.
- Hosts whose SMB port answers but that do not negotiate SMB2 (SMB1-only
  devices, other services) are reported and counted as reachable and failed.
- go-smb v0.12.0; Go 1.26 is required to build. Dependabot opens one grouped
  pull request a week.
- The Kerberos LDAP bind uses the gokrb5 fork that go-smb uses, so
  jcmturner/gokrb5 and seven modules only it needed are no longer
  dependencies.

### Fixed

- A password or hash attached to its short flag (`-pSecret`, `-Hhash`) was
  written unmasked into the XML header (and the new JSONL scan record and HTML
  report).
- Control characters in share names, remarks and error texts from scanned
  servers could reach the terminal through warnings and errors; every message
  now shows them escaped.
- `--threads 0` hung; it is refused.
- Null and guest scans reported `signing:false` for every host; the signing
  requirement now comes from the negotiation, for every session type.
- `hunt --forest` read every domain from the Global Catalog, which holds
  neither the operating system nor, for other domains, the last logon time:
  their computers came without an OS and `--active-within` dropped them all.
  The search of the forest root also returned the computers of its child
  domains, which were then counted and scanned twice. Each domain is now asked
  on one of its own DCs; the Global Catalog is used, with a warning, only for a
  domain none of whose DCs answers, or with `-k`, whose tickets are for the
  user's own realm, and only that domain's own computers are taken from it.
- `hunt -k` was refused by Active Directory ("AcceptSecurityContext error,
  data 57"): the Kerberos request asked for mutual authentication without
  requiring it.
- `hunt -k --proxy` sent the Kerberos exchanges of the LDAP bind straight to
  the KDC instead of through the proxy; they now go through it, over TCP.
- A Kerberos reply from the LDAP server with a truncated encrypted part
  crashed `hunt -k`; it is refused.
- `--debug` reported "failed to disconnect tree" for every share that go-smb
  had already disconnected.
- `hunt -k` with an `ldap/` service ticket from impacket's getST failed the
  bind ("wrong Token ID. Expected 0504, was 6030"): such tickets carry an RC4
  session key, and the RC4 wrap tokens of the bind's last step (RFC 4757) are
  now supported.
- `KRB5CCNAME=FILE:/path` left the SMB logons without the tickets: go-smb
  reads the variable as a bare path. The prefix is removed at start.
- A ticket cache without a TGT and without a ticket for the DC's `ldap/`
  service gave "No usable TGT or ST found in CCache"; the error now names the
  tickets the cache holds: with service tickets only, `--dc-hostname` must be
  the host name in the `ldap/` ticket.

## [1.4.1] - 2026-11-26

Safety and correctness release: every fix below could hurt a client network or
produce a wrong finding.

### Fixed

- A host that accepted TCP but never answered hung its worker forever. Every SMB
  and LDAP read and write is now bounded by `--io-timeout` (default `30s`), also
  through `--proxy`.
- Ctrl+C now stops the scan at once: open connections are closed, partial
  results are written, the XML file is terminated and the exit code is 130. A
  second Ctrl+C exits immediately.
- A wrong password no longer reaches every target. Credentials go to one target
  until a logon succeeds, and the scan stops after `--max-auth-failures`
  rejected logons (default `1`; `0` disables the guard). Logon failure, locked
  out, disabled, expired and must-change statuses, and the matching Kerberos
  errors, count as rejections. Once a logon has succeeded, a host outside the
  account's domain (or any host with `--local-auth`) that refuses the
  credentials is reported for that host only. Null and guest scans are not
  limited.
- Servers that map failed logons to Guest no longer produce results under the
  wrong identity. The session type (`user`, `guest`, `null`) is shown on the
  host line and in XML and HTML; in `auth` and `hunt` a guest-mapped logon
  counts as rejected credentials.
- The write check can now leave no trace: `--write-check mask` opens the share
  root with write access masks and creates nothing, reporting `WRITE`,
  `WRITE (SUBDIR)` and `WRITE (ACL)`; `--write-check off` skips it. Print
  queues, devices and IPC shares are never write-checked. The file probe now
  removes its file when the write fails and reports the full path of any file
  that may remain.
- `--recurse` is bounded: `--depth` (default `5` levels below the share root),
  directory symlinks and junctions are skipped unless `--follow-links`, and
  `--max-files` stops a share after that many entries. A symlink loop used to
  recurse until the server gave up.
- Targets: hostnames and FQDNs are accepted (and kept for the Kerberos SPN),
  `/31` and `/32` yield their hosts, full ranges such as
  `10.0.0.1-10.0.0.9` work, long comma-separated lists work, duplicate and
  overlapping entries are scanned once, target files accept `#` comments, and
  a target or exclusion file that does not exist is an error.
- `--exclude-hosts` keeps addresses, blocks and hostnames out of scope:
  excluded hostnames also exclude their IP addresses, a short name also
  excludes its FQDNs, and a target name that resolves into an excluded block is
  skipped.
- `hunt` no longer falls back from a failed Kerberos bind to a simple bind.
  When LDAPS and StartTLS both fail, a password is used in an NTLM bind instead
  of a simple bind, so it is never sent in clear text; `--allow-plaintext-ldap`
  permits a simple bind there.
- Connections that failed during negotiation or logon are closed instead of
  leaking, and a connection that waited for the first logon is negotiated again
  instead of failing.
- After Ctrl+C, shares whose checks were cut short are left out of the results
  instead of being reported as not readable and not writable.
- `--timeout` must be greater than 0.
- The guest module ends with "Finished executing guest module" (was "anon"),
  and file listings head the name column `Name` (was `ShareName`).

### Added

- CI on every push and pull request: gofmt, go vet, tests with the race
  detector, govulncheck, builds on Linux, Windows and macOS, and the Docker
  image.
- Container image on GitHub Container Registry, published with each release:
  `ghcr.io/vflame6/sharefinder`.
- `SECURITY.md`, `CONTRIBUTING.md` and issue templates.

### Changed

- `--write-check` defaults to `file`, the previous behaviour, until `mask` has
  been compared with `file` against Windows ACLs.
- `--recurse` now stops at depth 5 by default; use `--depth` to go deeper.
- Release binaries are built with the current stable Go toolchain; the Docker
  build uses Go 1.27.
- go-pkcs12 updated to v0.7.2 (GO-2026-5052).
