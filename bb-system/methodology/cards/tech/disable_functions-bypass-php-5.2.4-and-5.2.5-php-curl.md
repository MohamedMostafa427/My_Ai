# PHP 5.2.4/5.2.5 cURL safe_mode/open_basedir Bypass

`network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/disable_functions-bypass-php-5.2.4-and-5.2.5-php-curl.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/disable_functions-bypass-php-5.2.4-and-5.2.5-php-curl.md)

> A NUL-byte in a file:// URL passed to ext/curl on PHP 5.2.4/5.2.5 (CVE-2007-4850) desynchronizes the safe_mode/open_basedir validator from libcurl, giving arbitrary local file read.

## Fire when you see (fingerprints)
- phpinfo() shows PHP Version 5.2.4 or 5.2.5 AND 'cURL support => enabled'
- safe_mode or open_basedir active (legacy)
- Server-side endpoint that mirrors a user-controlled URL into curl_exec() (legacy SSRF-like)


## Detection
- Check phpinfo() for exact PHP Version (5.2.4/5.2.5) and cURL support enabled
- Test the one-liner against __FILE__ to confirm the script contents return


## Exploitation
- Inject a real NUL byte into a file:// URL so the validator approves the path after the NUL while libcurl uses the container before it, reading the post-NUL file
- Works even when allow_url_fopen is disabled because ext/curl handles file:// itself
- Deliver via an HTTP request body to a server-side endpoint that feeds user URLs to curl_exec()


## Escalation
- Arbitrary file read primitive -> chain with log poisoning / session file inclusion for code execution (no direct RCE from this bug alone)


## Bypasses
- Use double quotes or chr(0) for a real NUL byte; percent-encoding %00 will NOT work reliably
- If direct paths blocked, use relative traversal after the NUL (libcurl resolves it, not the open_basedir guard)


## Payloads
```
var_dump(curl_exec(curl_init("file://safe_mode_bypass\x00".__FILE__)));
curl_setopt($ch, CURLOPT_URL, 'file://prefix'.chr(0).'/etc/passwd');
file://x\x00../../../../etc/passwd
```


## Tools
- PHP ext/curl


## Notes
- Fixed in later 5.2.x (e.g. 5.2.6) by correcting ext/curl parsing; safe_mode removed in PHP 5.4
- Related: CVE-2006-2563 (PHP 4.4.2/5.1.4 file:// NUL open_basedir), PHP bugs #30609/#36223
- Any validator that checks before the NUL or lacks realpath-style resolution is prone to the same truncation


## Related
- CVE-2007-4850
- CVE-2006-2563
- disable_functions/open_basedir bypass (README.md)
- LFI
- SSRF
