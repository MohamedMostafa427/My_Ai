# Perl command-execution sinks (mod_perl backtick/qx// RCE)

`network-services-pentesting/pentesting-web/perl-tricks.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/perl-tricks.md)

> Perl code that builds a shell command string and runs it via backticks/qx//, system STRING, 2-arg open pipe or IPC::Open3 can give pre-auth RCE when request data (e.g. $r->uri()) reaches it in a mod_perl handler.

## Fire when you see (fingerprints)
- Apache mod_perl handlers (PerlModule in httpd.conf, e.g. MOD_SEC_EMC::AccessHandler)
- Perl access/auth handler using $r->uri() / request data
- Code with backticks, qx//, one-arg system STRING, open my $fh,"cmd |", IPC::Open3 with single command scalar, system('/bin/sh','-c',$x)
- Dell Unity/UnityVSA appliance (CVE-2025-36604) AccessTool.pm getCASURL
- Login/redirect branch reachable by omitting auth cookie (type eq 'login')


## Detection
- Inspect httpd.conf for PerlModule/MOD_PERL handler scopes to find a resolvable path the handler processes
- Send unauthenticated request so the login-redirect branch (type=='login') is taken
- Grep for backticks, qx//, open\s*\(|\||, system\s*\(\s*" to find string-based shells; build sink->request-entry ($r) call graph for pre-auth reachability
- Patch-diff modules assembling shell commands; look for inconsistent quoting between branches (login branch left unescaped)


## Exploitation
- Place shell metacharacters in the request-URI path so $r->uri() carries payload into the command string
- Terminate intended command and comment remainder when other args are quoted but URI is raw in one branch
- Requires both reachable attacker input AND shell interpretation — mod_perl/URI access alone is not injection


## Escalation
- Pre-auth command injection -> RCE as web-server user (Dell UnityVSA CVE-2025-36604)


## Bypasses
- Omit expected authentication cookie to reach unauthenticated login flow branch
- 'fixed everywhere but one branch' regressions — a single unescaped branch keeps the sink reachable


## Payloads
```
GET /ui/health;id HTTP/1.1
Separators: ; && | `` $() and encoded newline %0A per quote context
;id#  or  &&/usr/bin/id#
```


## Tools
- curl / raw HTTP
- grep (sink discovery)
- patch-diff


## Notes
- Hardening: argument-vector execution system('/usr/bin/curl','--silent','--',$url); avoid backticks/qx//; use 3-arg open / list form; URI::Escape + allowlists; identical sanitization across all branches
- Dell chain: AccessHandler -> make_return_address($r) -> getCASLoginURL(type='login') -> getCASURL($uri,'login')


## Related
- pentesting-web/command-injection
- pentesting-web/ssti-server-side-template-injection
