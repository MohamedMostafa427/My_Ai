# Database Leaks — Breach & Credential Search Engines

`generic-methodologies-and-resources/external-recon-methodology/database-leaks.md` · **recon** · [raw HackTricks page](../../../knowledge/raw/generic-methodologies-and-resources/external-recon-methodology/database-leaks.md)

> Catalog of data-breach / credential / infostealer / paste search engines plus a CLI to enumerate leaks by email, domain, username, phone or raw string.

## Fire when you see (fingerprints)
- You have a target email, username, domain, phone, IP, or password hash and want to check breach/leak exposure
- Hunting infostealer logs for stolen session cookies or infected identities tied to a target org
- Building a credential-exposure picture for an authorized engagement (OSINT phase)
- Want a single CLI to sweep multiple leak sources at once


## Detection
- Choose the engine by selector supported (email, username, domain, phone, IP, hash, URL, profile picture, crypto address) and by data class (breach dumps, paste records, infostealer logs, dark-web)
- For org-wide exposure prefer services that accept a domain and surface infostealer-infected identities + stolen session cookies (SpyCloud)
- Only use with authorization; avoid unnecessary exposure/retention of breach data
- Cross-check API access caveats against the Reconnaissance & Threat-Intelligence APIs catalog


## Exploitation
- Breach/credential search (email/username/domain/etc): DeHashed, Have I Been Pwned, WeLeakInfo, BreachDirectory, LeakCheck, Leak-Lookup, Scylla.so, Leaked.domains, LeakRadar
- Infostealer-log focused: SpyCloud (business email/domain -> exposed creds, infostealer-infected identities, stolen session cookies), InfoStealers.info, WhiteIntel (dark-web + brand monitoring)
- Paste-dump search/monitoring: PSBDMP
- Scammer-record search (profile pic, email, username, phone, crypto address, website): ScamSearch
- Indexed-source / selector search across sources: Intelligence X (email/domain/URL/IP/CIDR)
- Public documents + people/company + leak datasets: Library of Leaks
- Company email discovery: Findemail.io
- Scanner-activity + IP/CIDR by tags/CVEs: GreyNoise Visualizer
- Multi-source CLI sweep (passive, by email/username/domain/keyword/phone): Leaker (github.com/vflame6/leaker)


## Tools
- GreyNoise Visualizer
- DeHashed
- Have I Been Pwned
- ScamSearch
- Intelligence X
- SpyCloud
- WeLeakInfo
- BreachDirectory
- LeakCheck
- Findemail.io
- Library of Leaks
- LeakRadar
- InfoStealers.info
- Leak-Lookup
- Scylla.so
- Leaked.domains
- WhiteIntel
- PSBDMP
- Leaker (vflame6/leaker)


## Notes
- Use breach-data services only with authorization; minimize retention/exposure
- SpyCloud is the standout for stolen session cookies + infostealer-infected identities, which can feed session-hijack / ATO chains
- Overlaps with the threat-intel API catalog for API access and caveats


## Related
- generic-methodologies-and-resources/external-recon-methodology/reconnaissance-and-threat-intelligence-apis.md
