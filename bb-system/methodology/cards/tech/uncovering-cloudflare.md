# Uncovering CloudFlare

`network-services-pentesting/pentesting-web/uncovering-cloudflare.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/uncovering-cloudflare.md)

> Techniques and tooling to discover the real origin IP behind Cloudflare (and to bypass Cloudflare via its own trust model or scraping), so hostname-specific WAF/rate-limit protections can be circumvented.

## Fire when you see (fingerprints)
- cf-ray, cf-cache-status response headers; /cdn-cgi/trace endpoint
- Cloudflare IP ranges fronting the site; proxied A/AAAA records
- Cloudflare-managed hostnames leaked in JS/CSP/source maps: <worker>.<account>.workers.dev, <preview>-<worker>.<account>.workers.dev, <project>.pages.dev
- Cloudflare Tunnel / originless (Workers/Pages) deployments
- IUAM / Turnstile anti-bot challenge pages


## Detection
- Query historical DNS records and historical SSL certificates for pre-Cloudflare origin IPs
- Enumerate DNS-only A/AAAA/CNAME siblings: direct, origin, api, admin, cpanel, autodiscover, mail, mx, staging, IPv6-only hosts
- Audit DNS-only TXT/SPF/MX and mail infra - SMTP banners, bounce messages, Received headers can leak the real IP when web+mail share a box
- Abuse any SSRF in the web app to reveal the server IP
- Search a unique page string or favicon hash in Shodan/Censys (fav-up, CloudFlare-IP)
- Scan cloud provider IP ranges (AWS EC2 ip-ranges.json) with masscan + httpx using the victim Host header / hakoriginfinder
- Validate every candidate IP with correct Host header + SNI and compare status, title, favicon hash, body hash, headers, error pages, TLS SAN, JA3/JARM


## Exploitation
- Direct-to-origin requests with the victim Host header once origin IP is found, bypassing Cloudflare entirely
- Bypass Cloudflare through Cloudflare: if origin trusts the shared/global Authenticated Origin Pulls cert, place your own domain in Cloudflare pointed at the victim origin IP to bypass the victim's hostname-specific WAF/bot/rate-limit
- Bypass Cloudflare IP allowlists by proxying traffic through your own Cloudflare tenant (still a valid Cloudflare source IP)
- Reach the app via forgotten Cloudflare-owned hostnames (workers.dev / pages.dev) to dodge hostname-tuned WAF/Access/cache/rate-limit rules
- Scrape past Cloudflare via Google/archive.org cache, Cloudflare solvers, fortified stealth headless browsers, or smart proxies


## Escalation
- Direct origin access -> defeat all edge WAF/bot/rate-limit protections and re-test previously blocked attacks
- Own-Cloudflare-tenant bypass -> strip the victim's zone-specific protections while still appearing as legitimate Cloudflare traffic


## Bypasses
- Global AOP cert only proves 'from Cloudflare network', not 'from the victim's Cloudflare zone' - mTLS bypass via attacker's own tenant
- Cloudflare IP allowlist bypass via attacker-controlled Cloudflare zone/Worker/custom domain
- Hostname-specific WAF/Access rules bypassed via workers.dev / pages.dev alternate hostnames


## Payloads
```
curl -sk --resolve ${TARGET}:443:${IP} https://${TARGET}/ -D - -o /tmp/body
openssl s_client -connect ${IP}:443 -servername ${TARGET} </dev/null | openssl x509 -noout -subject -issuer -ext subjectAltName
cf-hero -f domains.txt -shodan -censys -securitytrails -title "Target title"
prips 1.0.0.0/30 | hakoriginfinder -h one.one.one.one
masscan --max-rate 10000 -p80,443 $(curl -s https://ip-ranges.amazonaws.com/ip-ranges.json | jq -r '.prefixes[]|select(.service=="EC2")|.ip_prefix') | grep open
httpx -json -list aws_webs.json -header Host: cloudflare.malwareworld.com -threads 250 -random-agent -follow-redirects
https://webcache.googleusercontent.com/search?q=cache:https://www.example.com/
```


## Tools
- CF-Hero (musana) - DNS/historical DNS/Shodan/Censys/ZoomEye/SecurityTrails with response matching
- CloudFlair (christophetd) - Censys certs (free Censys API now limited)
- CloakQuest3r, CloudPeler, crimeflare.org, leaked.site resolver
- fav-up / CloudFlare-IP (favicon hash)
- bypass-firewalls-by-DNS-history (vincentcox)
- hakoriginfinder (hakluke)
- masscan, httpx, curl --resolve, openssl s_client
- Scraping: CloudflareBypassForScraping, FlareSolverr, cloudscraper, cloudflare-scrape, CloudflareSolverRe, SeleniumBase (UC/CDP mode), puppeteer-extra stealth, playwright-stealth; smart proxies ScraperAPI/Scrapingbee/Oxylabs/Smartproxy/ScrapeOps


## Notes
- A single unproxied DNS record is enough to leak the origin box
- Favicon/unique-string matching only works if the origin returns the same response when hit by IP - often it won't
- If the target uses Cloudflare Tunnel or is originless (Workers/Pages), origin-IP hunting is a dead end; pivot to alternate hostnames or app-layer bugs
- Always validate candidates before trusting the first hit - direct origin usually won't emit cf-ray/cf-cache-status/cdn-cgi/trace


## Related
- external-recon-methodology/README.md (favicon hashes, CT logs, passive DNS)
- trickest.com cloudflare-bypass-discover-ip-addresses-aws

