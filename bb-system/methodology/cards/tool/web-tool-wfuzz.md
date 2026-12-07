# Wfuzz - web fuzzing (FUZZ keyword substitution)

`pentesting-web/web-tool-wfuzz.md` · **tool** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/web-tool-wfuzz.md)

> Wfuzz replaces the FUZZ keyword with payload values to fuzz any part of an HTTP request (path, params, body, headers, cookies, method, Host, Basic/NTLM auth), with rich response filtering including a baseline (BBB) comparator.

## Fire when you see (fingerprints)
- Any in-scope web app or API needing content/dir/param/vhost/method/value fuzzing
- Target returns the same 200/302/custom error for invalid requests (use baseline BBB filtering)
- Login forms, JSON APIs, OTP verification endpoints, REST paths


## Detection
- Baseline a nonexistent value then filter by deviation from BBB (c/l/w/h = code/lines/words/chars)
- Hide/show responses by code, line, word or char count to isolate interesting responses


## Exploitation
- Directory/file discovery, RESTful endpoint and parameter bruteforce
- Login/OTP bruteforce (POST body, JSON, paired user:pass lists)
- HTTP verb/method bruteforce (-X FUZZ)
- vhost / Host-header bruteforce (-H 'Host: FUZZ.example.com')
- Cookie/User-Agent/header value fuzzing
- Fuzz every GET param (-V allvars) or POST field (-V allpost) without manual FUZZ placement
- Path-parameter fuzzing (path%3BFUZZ=FUZZ)
- Encoder transforms on payloads (urlencode, md5, base64, hexlify, uri_hex, double urlencode), chainable (sha1-sha1@none)


## Bypasses
- fuzzhttpbypass (github.com/carlospolop/fuzzhttpbypass) - companion tool to bypass web protections
- --ip to connect to a chosen IP while keeping the URL Host (reverse-proxy / misrouting checks)
- -Z scan mode to not abort on connection/DNS errors


## Payloads
```
--hc BBB http://target.tld/FUZZ{this-should-not-exist-123}  (baseline)
--filter 'c=200 and h!=BBB'
-z range,000000-999999 --hh BBB -H 'Content-Type: application/json' -d '{"username":"admin","otp":"FUZZ"}'
-w users.txt -w passwords.txt -m zip -d 'username=FUZZ&password=FUZ2Z'  (paired lists)
-z list,GET-HEAD-POST-TRACE-OPTIONS -X FUZZ
-H 'Host: FUZZ.example.com' --hc 400,404,403 -t 100
--basic FUZZ:FUZ2Z  / --ntlm 'domain\FUZZ:FUZ2Z'
-V allvars --hc 404 'http://example.com/index.php?file=1&page=2&lang=en'
```


## Tools
- wfuzz (github.com/xmendez/wfuzz; apt install wfuzz / pip install -U wfuzz / docker ghcr.io/xmendez/wfuzz)
- fuzzhttpbypass
- SecLists / Arjun params.txt wordlists


## Notes
- Key switches: -R recursion depth, -L follow redirects, -m zip|chain iterators, -p proxy, -b cookies, --dump-recipe/--recipe to save & restore sessions, -e printers|encoders to list formats
- If pip install wfuzz breaks on recent Python, pip install -U wfuzz to latest upstream


## Related
- web-fuzzing
- external-recon-methodology (vhost recon)

