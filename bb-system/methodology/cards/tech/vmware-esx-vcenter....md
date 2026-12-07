# VMware ESX / vCenter Pentesting

`network-services-pentesting/pentesting-web/vmware-esx-vcenter....md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/vmware-esx-vcenter....md)

> Fingerprint and exploit VMware vCenter/ESXi over the vSphere SOAP SDK, then pivot to hypervisor-level ransomware/post-exploitation primitives once host command execution is obtained.

## Fire when you see (fingerprints)
- HTTPS service exposing /sdk/ endpoint
- /sdk/vimServiceVersions.xml lists vSphere API namespaces/versions (vSphere 4.0+)
- Anonymous SOAP RetrieveServiceContent returns AboutInfo block (name/version/build/osType/productLineId/apiType)
- apiType=VirtualCenter => vCenter Server; apiType=HostAgent => standalone ESX/ESXi
- ESXi console/SSH exposing esxcli, vpxa service, /etc/init.d/vpxa
- VMware TCP ports fingerprinted by nmap vmware-version / http-vmware-path-vuln scripts


## Detection
- nmap -sV --script "http-vmware-path-vuln or vmware-version" -p <PORT> <IP>
- msf auxiliary/scanner/vmware/esx_fingerprint
- msf auxiliary/scanner/http/ms15_034_http_sys_memory_dump
- curl -sk https://vcenter.target/sdk/vimServiceVersions.xml for supported API versions
- Anonymous SOAP RetrieveServiceContent POST to /sdk/ to pull exact build number, then match build against VMware/Broadcom advisories


## Exploitation
- Credential bruteforce via msf auxiliary/scanner/vmware/vmware_http_login
- Post-credential: additional metasploit scanner modules for information gathering
- Hypervisor takeover once ESXi console/SSH command exec obtained: disable firewall, stop vpxa to cut vCenter control, rotate root password
- ESXi ransomware operations (RansomHouse/Mario-family) — develop/infiltrate/deploy/extort workflow against virtual estates
- MrAgent-style C2 instruction channel (Config/Info/Exec/Run/Remove/Abort/Quit/Welcome) to operate many hypervisors without interactive shells
- Mario encryptor targets VM artefacts (vmdk/vmem/vmsd/vmsn/vswp, ova/ovf, vib, Veeam vbk/vbm) with sparse multi-key encryption


## Escalation
- Exact build disclosure -> precise CVE matching against Broadcom advisories
- Valid creds -> vCenter management compromise -> enumerate/stage across all ESXi hosts
- Host command exec -> stop vpxa (isolate from vCenter) + passwd root (lock out admins) -> deploy encryptor


## Bypasses
- esxcli network firewall set --enabled false to remove host firewall
- Welcome instruction abuses esxcli system welcomemesg set to show ransom banner
- Encryptor skips files already suffixed .emario/.marion/.lmario/.nmario/.mmario/.wmario to avoid double-encryption


## Payloads
```
curl -sk https://vcenter.target/sdk/vimServiceVersions.xml
curl -sk https://vcenter.target/sdk/ -H 'Content-Type: text/xml' --data '<soap:Envelope...><RetrieveServiceContent xmlns="urn:internalvim25"><_this xsi:type="ManagedObjectReference" type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent></soap:Envelope>'
uname -a; esxcli --formatter=csv network nic list; /etc/init.d/vpxa stop; passwd root
```


## Tools
- nmap (http-vmware-path-vuln, vmware-version scripts)
- metasploit (esx_fingerprint, vmware_http_login, ms15_034)
- curl
- esxcli
- MrAgent (management agent)
- Mario (encryptor)
- ProjectDiscovery nuclei vmware-detect template


## Notes
- AboutInfo build number is the key pivot for exact unauthenticated version/CVE matching
- Hypervisor post-ex section is reference intel on RansomHouse TTPs — destructive, study-only, never run encryption against a target
- Agents keep mutex-protected JSON config+telemetry blobs and pad samples with junk code to slow static analysis


## Related
- Linux LPE via VMware Tools service discovery (CWE-426 / CVE-2025-41244)
- vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
