# Veeam Service Provider Console (VSPC)

`network-services-pentesting/pentesting-web/veeam-service-provider-console.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/veeam-service-provider-console.md)

> Veeam VSPC backup control plane whose agent RPC channel allows GUID-based session identity confusion (CVE-2026-58073) leading to unrestricted RPC, agent-certificate issuance, and authenticated rooted-path arbitrary file write to the IIS webroot for unauthenticated RCE.

## Fire when you see (fingerprints)
- Web console on TCP/80 or TCP/443 showing a VSPC build number
- ConnectionHub agent channel on TCP/9999 (direct) or TCP/6180 (Cloud Connect relay)
- Agent certificate subject encoding: CN=<agentId GUID>, O="<companyId GUID>[;<clusteredAgentId GUID>]", OU=<locationId GUID>
- Registry key HKLM\SOFTWARE\Veeam\VAC\Agent\AgentId on managed Windows endpoints
- Logs under %ProgramData%\Veeam\Veeam Availability Console\Log\ (ConnectionHub.log, AgentAuthorization.log, Agent_Communication.log)
- Affected builds: VSPC 9.2.1.33875 and all earlier v9; fixed 9.3.0.35057


## Detection
- Locate web console on 80/443 and record displayed build
- Probe TCP/9999 from management AND tenant networks, and TCP/6180 for Cloud Connect relays
- Run Bishop Fox CVE-2026-58073-check: advertises protocol v6 (requires 'Requested receiver not found'), then v7 - unpatched closes socket with zero bytes, patched returns parsed receiver-not-found XML
- Capture both the outer ConnectionHub handshake and the tunneled TLS exchange (auth is not at the first parser)
- TLS 1.2 capture exposes client Certificate (and its GUIDs) before ChangeCipherSpec to an on-path observer


## Exploitation
- Reach TCP/9999 or the TCP/6180 relay
- Obtain a connected agent's certificate subject GUIDs (TLS1.2 capture, BUILTIN\Users reading HKLM Veeam registry/logs/cert, or existing console/API access)
- Present a self-signed cert containing those GUIDs; failed chain validation still completes enrollment as guest because strong cert authorization is disabled by default
- Abuse the unbound process-global login dictionary lookup (clusteredAgentId not bound to cert/TLS/socket) to inherit the real agent's authorization, skipping anonymous/secondary-agent RPC interceptors = unrestricted default method invocation
- Call IServerCertificateDispatcher.IssueCertificateForAgent to receive a genuine PKCS#12 bundle+password+private key+agent cert signed by the console agent root CA
- Reconnect with the genuine cert (durable foothold, no longer needs victim agent online)
- Call SaveFiles RPC with a rooted Windows destination to write arbitrary files as the VSPC service account


## Escalation
- Transient session confusion -> durable authenticated foothold via issued agent certificate (survives victim going offline; upgrade does NOT revoke pre-upgrade certs)
- SaveFiles arbitrary write into IIS webroot (C:\inetpub\wwwroot) -> write server-side page and request it -> RCE as app-pool identity
- Also target service-binary dirs / config sinks for code or config execution


## Bypasses
- Rooted-path override: Path.Combine(shareRoot, 'C:\inetpub\wwwroot') discards the share root, giving arbitrary write WITHOUT ..\ sequences so traversal-only signatures miss it
- Self-signed cert failing chain validation still enrolls because strong cert authorization off by default
- Software upgrade fixes issuance but does NOT invalidate already-issued agent certificates (revocation gap)


## Payloads
```
var target = Path.Combine(shareRoot, package.DefinedPathSubfolder); var file = Path.Combine(target, item.FileName);  // item.FileName = C:\inetpub\wwwroot\shell.aspx overrides root
CN=<agentId GUID>, O="<companyId GUID>;<clusteredAgentId GUID>", OU=<locationId GUID>  (forged subject GUIDs)
```


## Tools
- BishopFox/CVE-2026-58073-check (python3 cve_2026_58073_check.py host [--brief] [-f targets.txt --json])


## Notes
- Review pattern for RMM/MDM/backup/IoT control planes: attacker-controlled device/tenant ID looked up in shared login state after permissive enrollment = identity confusion; bind lookups to validated cert thumbprint/channel-bound token
- After any temp authz bypass, enumerate certificate-issuance/key-rotation/bootstrap-token/device-recovery RPCs
- Detection: ConnectionHub.log holds 'Suspicios'/'Suspicious call from channel Id' guard on patched servers; correlate cert-validation-failure -> channel replacement -> IssueCertificateForAgent -> 'Saving file' outside expected shares
- Remediation requires upgrade to 9.3.0.35057 (no 9.2.x hotfix); restrict TCP/9999 and assess all 6180 paths; obtain cert revocation guidance from Veeam


## Related
- generic-hacking/archive-extraction-path-traversal.md
- network-services-pentesting/pentesting-web/iis-internet-information-services.md
