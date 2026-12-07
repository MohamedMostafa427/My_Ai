# Reconnaissance & Threat-Intelligence API Catalog

`generic-methodologies-and-resources/external-recon-methodology/reconnaissance-and-threat-intelligence-apis.md` · **recon** · [raw HackTricks page](../../../knowledge/raw/generic-methodologies-and-resources/external-recon-methodology/reconnaissance-and-threat-intelligence-apis.md)

> Catalog of external OSINT / reputation / breach / enrichment APIs for enriching IPs, domains, emails, companies and certs during external recon.

## Fire when you see (fingerprints)
- You have an IP, domain, email, username, or company name and need to enrich or reputation-check it during external recon
- Need historical DNS / passive infrastructure data to hunt an origin IP behind a CDN
- Need internet-scan / exposure data (open services, certs) for a host or search query
- Need breach/paste exposure checks for an email or domain
- Need to find publicly exposed cloud-storage buckets by keyword


## Detection
- Pick the service by selector type: IP reputation/geo/ASN, domain reputation/tech, email verification/reputation/enrichment, company enrichment, breach/paste, internet-scan, cert/host datasets, or bucket search
- Confirm current vendor docs, quotas, pricing and permitted uses before sending customer identifiers or sensitive data (terms change frequently)
- Validate any historical-DNS 'origin IP' result — passive DNS does not reliably bypass a CDN
- Note deprecations: RiskIQ/PassiveTotal moved into Microsoft Defender TI; BinaryEdge discontinued (site redirects, API refuses); GhostProject is historical/high-risk


## Exploitation
- IP reputation/malice: Project Honey Pot, FraudGuard, SpamCop, GreyNoise (scanning observations), IBM X-Force Exchange, FortiGuard (categorization)
- IP geo/ASN/org enrichment: IPinfo, IP2Location.io (datacenter/proxy/VPN fields), IPQuery.io
- Bot/abuse check (IP/username/email): BotScout
- Email find/verify/reputation: Hunter (find+verify pro emails), EmailRep (risk signals), Clearbit + FullContact (email/domain/company enrichment)
- Domain tech fingerprint + relationships: BuiltWith; domain reputation: myWOT; DNS recon: DNSDumpster, NMMapper subdomain finder, Netcraft infra intel
- Historical DNS / passive infra: SecurityTrails (historical resolutions, domains per IP/NS)
- Internet-scan / exposure: Shodan (per-IP/host/query), Censys (host/cert/domain/service datasets — different model from Shodan)
- Threat-intel indicators: AlienVault OTX, Intelligence X (domains/IPs/emails + indexed leaked data), Microsoft Defender TI (ex-RiskIQ)
- Breach/paste exposure: Have I Been Pwned (breach + Pwned Passwords by hash prefix, no plaintext), DeHashed (breach selectors + API), psbdmp (paste search), Intelligence X; historical/high-risk: GhostProject
- Public cloud bucket search: GrayHatWarfare (buckets.grayhatwarfare.com) by keyword
- Domain/IP lookup + free compromised lists (phishing, sinkholed-malware domains, 48h honeypot attackers): NetAPI (web lookups + compromised-check need no account; API lookups need paid plan)


## Tools
- Project Honey Pot
- BotScout
- Hunter
- AlienVault OTX
- Clearbit
- BuiltWith
- FraudGuard
- FortiGuard
- SpamCop
- myWOT (Web of Trust)
- IPinfo
- SecurityTrails
- FullContact
- RiskIQ / Microsoft Defender Threat Intelligence
- Intelligence X
- IBM X-Force Exchange
- GreyNoise
- Shodan
- Censys
- GrayHatWarfare
- DeHashed
- psbdmp
- EmailRep
- GhostProject (historical)
- BinaryEdge (discontinued)
- Have I Been Pwned (incl. Pwned Passwords)
- IP2Location.io
- IPQuery.io
- NetAPI
- DNSDumpster
- Netcraft
- NMMapper


## Notes
- APIs, quotas, pricing and permitted uses change often — confirm vendor docs + engagement authorization before sending customer identifiers or sensitive data
- Have I Been Pwned Pwned Passwords checks by hash prefix and does NOT reveal plaintext passwords
- BinaryEdge is unavailable (site redirects to Coalition transition notice, API refuses requests)
- RiskIQ PassiveTotal capabilities transitioned into Microsoft Defender Threat Intelligence; use current MS docs
- Handle breach data and personal data only with authorization and minimal exposure


## Related
- generic-methodologies-and-resources/external-recon-methodology/README.md
- generic-methodologies-and-resources/external-recon-methodology/database-leaks.md
