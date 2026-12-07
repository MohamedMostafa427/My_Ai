# External Recon Methodology

`generic-methodologies-and-resources/external-recon-methodology/README.md` · **recon** · [raw HackTricks page](../../../knowledge/raw/generic-methodologies-and-resources/external-recon-methodology/README.md)

> End-to-end external attack-surface mapping: company acquisitions -> ASNs/IP ranges -> domains -> subdomains -> IPs -> web servers -> cloud assets -> emails -> credential/secret leaks, each pivot looped recursively as new seeds appear.

## Fire when you see (fingerprints)
- Scope is "everything the company owns" and you must enumerate what that actually is
- Starting a brand-new target and need to build the full asset inventory before hunting
- Need to expand scope: find acquisitions, sibling orgs, forgotten domains, and legacy/takeover-able infrastructure
- Need CloudFlare-origin bypass candidates via historical IPs
- Need to correlate seemingly unrelated hosts to the same org (favicon, trackers, TLS org, DMARC, copyright string)


## Detection
- 1. Acquisitions: find companies owned by the main company (Crunchbase 'acquisitions', Wikipedia, SEC/EDGAR, investor relations, Companies House, OpenCorporates, GLEIF LEI) -> yields in-scope companies
- 2. ASNs: find each company's ASN -> IP ranges, via bgp.he.net / ipinfo.io / regional RIRs (AFRINIC/ARIN/APNIC/LACNIC/RIPE), amass intel, BBOT auto-ASN summary, ASNLookup
- 3. Vuln-scan in-scope hosts (Nessus/OpenVAS/Nuclei) + port scan (Shodan/Censys/ZoomEye) if allowed; brutespray default creds
- 4. Domains: find main domains per company then expand via Reverse DNS, Reverse Whois loop, Trackers, Favicon hash, Copyright string, CRT time correlation, Certificate Transparency, DMARC, Passive DNS, Shodan org/ssl filters
- 5. Subdomains: DNS records + zone transfer, OSINT passive sources, DNS brute-force, second-round permutation brute-force, VHost discovery, CORS brute-force, bucket brute-force, CT-log monitoring
- 6. IPs: recollect all IPs from ranges + DNS; find historical IPs (SecurityTrails) for CloudFlare bypass; port-scan non-CDN IPs
- 7. Web servers: httprobe/fprobe/httpx to find live web, then screenshot everything (EyeWitness/Aquatone/gowitness) and triage with eyeballer
- 8. Public cloud assets: keyword list + bucket wordlists -> permutations -> cloud_enum/S3Scanner/cloudlist
- 9. Emails: theHarvester/hunter.io/snov.io/minelead; 10. Credential leaks: leak-lookup/dehashed; 11. Secret leaks: GitHub (Leakos+gitleaks, dorks), pastes (Pastos), Google dorks (Gorks)
- 12. Public code vuln analysis (Snyk, code-review tools); loop every pivot on each newly discovered domain/org identifier


## Exploitation
- Acquisition discovery -> feed sibling companies back into ASN/whois pivots
- amass intel -org tesla ; amass intel -asn 8911,50313,394161 ; amass intel -d tesla.com -whois
- BBOT subdomain-enum auto-aggregates ASNs: bbot -t tesla.com -f subdomain-enum
- Reverse whois loop: pivot on org name/email/phone/address to find more registries (ip.thc.org, viewdns, reversewhois.io, whoxy, DomLink)
- Tracker correlation: same Google Analytics/Adsense ID across sites = same team (Udon, BuiltWith, Publicwww, SpyOnWeb, StackScan)
- Favicon hash pivot: MMH3 over base64-encoded favicon bytes -> Shodan http.favicon.hash / FOFA icon_hash; treat as indicator not proof, validate with title/body-hash/TLS SANs/ports; probe manifest/apple-touch-icon/browserconfig.xml beyond /favicon.ico
- TLS pivot: read org name from main site cert then shodan ssl:"Tesla Motors" / sslsearch; shodan org:"Tesla, Inc."
- CRT time correlation: certbot cron renews all certs together -> timestamp/CT-log-position correlation reveals related domains (crt.sh, certspotter, censys, chaos)
- DMARC pivot: dmarc.live / dmarc-subdomains find domains sharing DMARC record; copyright/uniq-string: shodan http.html:"Copyright string"
- Subdomain OSINT at scale via crt.sh, rapiddns, anubisdb, gau --subs, SubDomainizer/subscraper JS scraping, chaos (free BB subdomains)
- DNS brute-force with resolvers + permutation second round (dnsgen/goaltdns/gotator/altdns/dmut/alterx, smart: regulator/subzuf)
- VHost brute-force on an IP hosting multiple sites -> reach internal/hidden endpoints; CORS brute-force via Origin header reflection to discover subdomains
- Historical-IP -> CloudFlare origin bypass; subdomain/domain takeover on dangling records; passive takeover of reassigned cloud IPs (authorized scope only)
- Secret leaks: Leakos downloads all org+dev public repos and runs gitleaks; also runs gitleaks over provided web URLs; Pastos searches 80+ paste sites; Gorks runs Google-hacking-DB dorks


## Payloads
```
amass intel -org tesla
amass intel -asn 8911,50313,394161
amass intel -d tesla.com -whois
bbot -t tesla.com -f subdomain-enum
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1
dnsrecon -a -d tesla.com
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
httpx -l targets.txt -favicon
shodan search http.html:"Copyright string"
ssl:"Tesla Motors"  (shodan filter)
org:"Tesla, Inc."  (shodan filter)
curl https://ip.thc.org/tesla.com
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
curl -s "https://rapiddns.io/subdomain/tesla.com?full=1" | grep -oE "[\.a-zA-Z0-9-]+\.tesla.com" | sort -u
curl -s "https://crt.sh/?q=%25.tesla.com" | grep -oE "[\.a-zA-Z0-9-]+\.tesla.com" | sort -u
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
subfinder -d tesla.com -silent
amass enum -d tesla.com | grep tesla.com
assetfinder --subs-only tesla.com
theHarvester -d tesla.com -b "anubis,baidu,bing,binaryedge,censys,certspotter,crtsh,dnsdumpster,duckduckgo,fullhunt,github-code,google,hackertarget,hunter,intelx,otx,rapiddns,securityTrails,sublist3r,threatcrowd,urlscan,virustotal,zoomeye"
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt ; ./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
puredns bruteforce all.txt domain.com
cat subdomains.txt | dnsgen -
echo www | subzuf facebook.com
python3 main.py adobe.com adobe adobe.rules (regulator)
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```


## Tools
- Crunchbase
- Wikipedia
- SEC/EDGAR
- Companies House
- OpenCorporates
- GLEIF LEI
- bgp.he.net
- ipinfo.io
- AFRINIC
- ARIN
- APNIC
- LACNIC
- RIPE NCC
- amass
- BBOT
- ASNLookup
- Nessus
- OpenVAS
- Nuclei
- Shodan
- Censys
- ZoomEye
- brutespray
- dnsrecon
- SecurityTrails
- massdns
- dnsx
- ip.thc.org
- viewdns.info
- reversewhois.io
- whoxy
- reversewhois.domaintools.com
- whoisxmlapi
- domainiq
- whoisfreaks
- DomLink
- Udon
- BuiltWith
- Publicwww
- SpyOnWeb
- StackScan
- favihash.py
- mmh3
- httpx
- FOFA
- Nuclei favicon rules
- crt.sh
- sslmate certspotter
- censys search
- chaos / chaos-client
- dmarc.live
- dmarc-subdomains
- dmarcian
- sslsearch
- assetfinder
- DomainTools / DNSDB
- subfinder
- findomain
- OneForAll
- Sudomy
- vita
- theHarvester
- AnubisDB
- RapidDNS
- gau
- SubDomainizer
- subscraper
- censys-subdomain-finder
- DomainTrail.py
- chaospy
- public-bugbounty-programs
- dnsvalidator
- trickest resolvers
- gobuster
- shuffledns
- puredns
- aiodnsbrute
- dnsgen
- goaltdns
- gotator
- altdns
- dmut
- alterx
- regulator
- subzuf
- Trickest workflows
- HostHunter
- ffuf
- wfuzz
- vhostbrute
- VHostScan
- hakip2host
- NetAPI
- sublert
- masscan
- httprobe
- fprobe
- EyeWitness
- HttpScreenshot
- Aquatone
- Gowitness
- webscreenshot
- eyeballer
- cloud_enum
- CloudScraper
- cloudlist
- S3Scanner
- AWSBucketDump wordlist
- hunter.io
- snov.io
- minelead.io
- leak-lookup
- dehashed
- Leakos
- gitleaks
- Pastos
- google-hacking-database
- Gorks
- Snyk
- reNgine
- Osmedeus
- reconftw
- EchoPwn
- nmap


## Notes
- Every pivot is recursive: each new domain/org-name/email/favicon/cert re-seeds acquisitions, reverse-whois, passive-DNS, and favicon matching
- Watch the CloudFlare caveat: a domain may be hosted on an IP not owned by the client -> out of scope
- Favicon/tracker matches are leads, not proof -> validate with TLS SANs, body hash, headers, ports (honeypot/shared-icon risk)
- StackScan asset pivoting (any served asset path, not just tracker IDs) is a newer estate-correlation vector relevant to this engagement's self-hosted bundle-name correlation


## Related
- generic-methodologies-and-resources/external-recon-methodology/github-leaked-secrets.md
- generic-methodologies-and-resources/external-recon-methodology/wide-source-code-search.md
- reconnaissance-and-threat-intelligence-apis.md
- pentesting-methodology.md
