# Werkzeug / Flask Debugger - Console RCE, PIN crack, CL.0 smuggle

`network-services-pentesting/pentesting-web/werkzeug.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/werkzeug.md)

> An exposed Werkzeug/Flask interactive debugger exposes /console for arbitrary Python RCE; when PIN-locked, arbitrary file read lets you reconstruct the PIN, and certain Werkzeug versions mishandle Unicode header chars enabling a CL.0 request-smuggling condition.

## Fire when you see (fingerprints)
- /console endpoint present (Werkzeug interactive debugger)
- Debug error/traceback page styled by Werkzeug; text 'The console is locked and needs to be unlocked by entering the PIN. You can find the PIN printed out on the standard output...'
- Flask app (modname flask.app, app class Flask); server header or traceback referencing werkzeug
- Debugger PIN cookie named __wzd<hex> (derived from the PIN hash)
- Modern Werkzeug returns 400 for untrusted browser Host to the debug console; localhost/127.0.0.1 trusted by default
- Older versions accept Unicode header characters and do not close the request (keep-alive)


## Detection
- Request /console directly; if unlocked you get a Python eval prompt
- Force an exception to render the debug traceback and reveal whether the console is PIN-locked
- Compare debugger access using the expected Host vs an unrelated host routed to the same server (400 on untrusted host => modern/hardened; response under another host => review config/version, not an automatic RCE claim)
- For CL.0 smuggle: send a request with certain Unicode header characters plus Connection: keep-alive and observe whether the body is treated as a new HTTP request


## Exploitation
- Unlocked console: run __import__('os').popen('whoami').read(); for arbitrary Python/OS command execution
- PIN-locked + arbitrary file read: reconstruct probably_public_bits (username, modname=flask.app, app __name__=Flask, mod __file__ = full path to flask/app.py - try app.pyc if app.py missing) and private_bits (str(uuid.getnode()) MAC as decimal, get_machine_id())
- Leak MAC: find active iface via /proc/net/arp then read /sys/class/net/<dev>/address; convert hex MAC to decimal
- get_machine_id(): concat /etc/machine-id (or /proc/sys/kernel/random/boot_id) with last-slash segment of /proc/self/cgroup first line
- Run the PIN-generation script: SHA1 (MD5 on old versions) over chained bits + salts 'cookiesalt' and 'pinsalt', format 9 digits into groups
- CL.0 smuggle via Unicode header chars: server breaks on the header but with keep-alive leaves the connection open and the body is parsed as the next HTTP request


## Escalation
- Console RCE => full command execution on the host
- PIN reconstruction => unlock console => RCE
- CL.0 smuggling => request smuggling / desync primitive


## Bypasses
- PIN protection bypassed via arbitrary-file-read + version-correct PIN algorithm
- Old Werkzeug: switch hashing algorithm from SHA1 back to MD5 to match the PIN


## Payloads
```
__import__('os').popen('whoami').read();
cookie_name = '__wzd' + h.hexdigest()[:20]
h.update(b'cookiesalt') ; h.update(b'pinsalt')  // salts in PIN derivation
leak /proc/net/arp, /sys/class/net/<dev>/address, /etc/machine-id, /proc/self/cgroup
```


## Tools
- Werkzeug-Debug-RCE (github.com/its-arun/Werkzeug-Debug-RCE)
- Metasploit Werkzeug debug module
- wconsole_extractor (github.com/Ruulian/wconsole_extractor) - automated PIN extraction via file-read
- PIN-generation Python script (hashlib + itertools.chain)


## Notes
- Get the exact deployed Werkzeug version's debug/__init__.py - the PIN algorithm changed over time (md5->sha1 at 2.0.0)
- Modern Werkzeug restricts the debug console to trusted hosts (400 otherwise); host behavior alone does not establish an exploit path - requires developer interaction + known exception route + PIN in the old localhost-bound scenario
- CL.0 condition from Werkzeug issue #2833 / 'Twisty Python' writeup


## Related
- pentesting-web/unicode-injection/README.md
- http-request-smuggling (CL.0)
- SSTI / Flask Jinja2

