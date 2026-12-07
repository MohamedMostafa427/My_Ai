# Third-Party Tools and Resources

`generic-methodologies-and-resources/third-party-tools-and-resources.md` · **tool** · [raw HackTricks page](../../../knowledge/raw/generic-methodologies-and-resources/third-party-tools-and-resources.md)

> A curated link-list of external BlueTeam, OSINT, WEB, Windows, Firmware and misc offensive/defensive tools and services — a reference catalog, not a methodology.

## Fire when you see (fingerprints)
- Not a target-fingerprint page: this is a tooling catalog consulted when you need a tool for a recon/web/osint/firmware/windows task
- Use when choosing subdomain-enum, dork, crawling, Burp-extension, or firmware-analysis tooling


## Detection
- Page itself has no detection content; it indexes tools you run during recon/scanning phases


## Exploitation
- Not an exploitation page; selects tooling for each engagement phase (recon, scanning, OSINT, firmware, Windows post-ex)


## Tools
- OSINT: Shodan, Censys, ZoomEye, FOFA, Onyphe, BinaryEdge, Hunter.io, SpiderFoot, builtwith, gitleaks, kamerka, google_dork_list, nmmapper subdomain finder
- WEB recon/scan: Sublist3r, amass, aiodnsbrute, crt.sh, httprobe, hakrawler, JSFinder, masscan, skipfish, ATSCAN, XSpear, github-subdomains.py
- Burp extensions: Bookmarks (avoid repeater tab sprawl), Autorize (authz testing), Trishul (SQLi/XSS/SSTI), Dr.-Watson (offline domain/IP discovery), postMessage-tracker (Chrome ext)
- Multi-vuln: xrcross (XSS/SSRF/CORS/SSTI/IDOR/RCE/LFI/SQLI), WebHackersWeapons (tool list)
- Open-redirect: dom-red; KeyFinder (key discovery); MyFuzzingDict (web files dict)
- Firmware: firmwalker, FACT_core, bytesweep-go, FIRMADYNE (emulation), owasp-fstm methodology, IoTGoat (practice)
- Windows post-ex: PoisonHandler (lateral), Grouper2 (GPO misconfig), xencrypt (PS payload encrypt), Ninja C2, injection (process injection), Red_Team scripts, AD Exploitation Cheat Sheet
- BlueTeam: attack_monitor, BLUESPAWN, lil-pwny (disclosed accounts), DeTTECT
- Misc: Sourcetrail (static code analysis), scantron (scan automation), bbrecon (BB program info), awesome-electronjs-hacking, my-arsenal-of-aws-security-tools, endlessh (SSH tarpit), IP rotation for brute-force


## Notes
- Page explicitly warns: validate each project's maintenance status; use only on authorized systems
- It is a collection of third-party tools/services, NOT a recommended testing methodology
- Many links are dated (2018-2020 era); verify liveness before relying on them


## Related
- OWASP Web Security Testing Guide (planning web tests)
- firmware-analysis (hardware-physical-access)

