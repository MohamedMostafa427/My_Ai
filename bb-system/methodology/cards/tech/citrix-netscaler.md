# Citrix NetScaler ADC and Gateway

`network-services-pentesting/pentesting-web/citrix-netscaler.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/citrix-netscaler.md)

> NetScaler ADC/Gateway fingerprinting plus pre-auth log-poisoning root command injection (CVE-2026-88771) and a DTLS handshake-length-confusion memory overflow to RCE (CVE-2026-88772) on the VPN data plane.

## Fire when you see (fingerprints)
- Gateway portal serves /vpn/js/rdx/core/lang/rdx_en.json.gz unauthenticated (gzip starts 1f 8b 08 08, names rdx_en.json)
- Pre-auth endpoint /nf/auth/doAuthentication.do with login/passwd/nsg-x1-logon-button fields
- HTTPS management plane on 80/443; DTLS VPN virtual server on UDP (watchTowr used 9462, configurable)
- DTLS enabled by default on VPN virtual servers unless -dtls OFF
- Build strings like 13.1-51.15, 14.1-73.30


## Detection
- Fingerprint build from gzip header mtime (bytes 4-7 little-endian Unix timestamp) of rdx_en.json.gz
- Fox-IT scan-citrix-netscaler-version.py maps timestamp -> build and flags affected versions
- nmap -Pn -sV -p80,443 <target>; nmap -Pn -sU -sV -p9462 <target>
- DTLS cookie exchange: ClientHello -> parse HelloVerifyRequest cookie -> second ClientHello (NOT authentication, keeps parser reachable)
- Unknown timestamp = unknown version, not proof of non-vulnerability


## Exploitation
- CVE-2026-88771 pre-auth log poisoning: URL-encoded login value on /nf/auth/doAuthentication.do plants a Pitboss-looking log line (NSPPE engine name) consumed by ns_monuploadd_err.pl -> extracted core-file name reaches backtick find = root RCE
- Other logged inputs (User-Agent, request params) can carry payload if they reach the same log consumer
- CVE-2026-88772 DTLS handshake-length confusion: record walker uses 'length', reassembly uses 'fragment_length'; craft 1459-byte record with hidden second header so interpretations consume different physical bytes
- Send 120 records with primary fragment offsets 0..119 so reassembly declares message_seq=2 complete while NSB chain retains full records -> 173665 copied bytes into 0x8c00 (35840) scratch = ~137825-byte overflow
- .bss forward overwrite -> repair global list pointer (non-PIE stable addrs) -> overwrite object method-table pointer -> forged vtable slot -> indirect-call hijack -> ROP mprotect(page,0x1000,7) -> shellcode


## Escalation
- Pre-auth log line -> root command execution (collection may lag up to 24h, or forced by local /netscaler/ns_monuploadd_err.pl -WR)
- SAML parser crash -> nsaaad failures -> Pitboss reboot -> post-reboot call-home processes poisoned log = root exec (Rapid7 CVE-2026-88771 + CVE-2026-88779 chain)
- DTLS overflow -> IP control -> RWX page -> shellcode -> arbitrary file write (watchTowr PoC)


## Bypasses
- DTLS stateless cookie exchange is anti-amplification only, not an auth boundary — post-cookie record/reassembly parser is pre-auth reachable
- HTTP response / reflected login value is NOT the execution result; verify side effect (e.g. /var/tmp/proof)


## Payloads
```
login=<urlencode_all>pitboss PPE unexpectedly died NSPPE;id>/var/tmp/proof;# X</urlencode_all>&passwd=x&savecredentials=false&nsg-x1-logon-button=Log+On
DTLS record: primary hdr length=120 message_seq=2 fragment_offset=i fragment_length=1; hidden hdr length=1434 message_seq=3 fragment_offset=0 fragment_length=1434
```


## Tools
- Fox-IT citrix-netscaler-triage scan-citrix-netscaler-version.py
- watchTowr-vs-Citrix-Netscaler-CVE-2026-88771.py (--target --command; only sends request, advises waiting)
- watchTowr-vs-Citrix-Netscaler-CVE-2026-88772.py (--target --port 9462 --path --content; destructive exploit, not scanner)
- nmap
- curl


## Notes
- Fixed builds: 14.1-73.37, 13.1-64.23, 14.1-FIPS 14.1-73.37, 13.1-FIPS/NDcPP 13.1-37.279
- CVE-2026-88772 patch (14.1-73.37) adds a remaining-capacity counter validating every NSB length before memcpy
- watchTowr 88772 PoC uses hard-coded 14.1-73.30 addresses; layout mismatch can crash/corrupt nsppe
- Reusable bug pattern: logical reassembly completion from fragment spans while later stage consumes unsliced backing buffers
- Disabling DTLS is not a complete substitute for upgrading
- Public remote force-pickup trigger for the log sink was NOT disclosed


## Related
- command-injection.md (second-order log-to-shell)
- saml-attacks
- binary-exploitation/pie
- binary-exploitation/rop
- binary-exploitation/no-exec-nx
- binary-exploitation/stack-overflow
- enterprise-vpn-attack skill
