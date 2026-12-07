# DOM Invader (Burp Suite)

`pentesting-web/xss-cross-site-scripting/dom-invader.md` · **tool** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/dom-invader.md)

> Burp's built-in Chromium browser tool that auto-instruments JS sources/sinks to find DOM XSS, prototype pollution, DOM clobbering and postMessage web-message bugs, generating PoCs on the fly.

## Fire when you see (fingerprints)
- Testing client-side / DOM XSS, prototype pollution, DOM clobbering, or postMessage handlers
- Using Burp Suite's embedded Chromium browser


## Detection
- Enable: Proxy ➜ Intercept ➜ Open Browser; Burp logo ➜ DOM Invader ➜ toggle Enable ON ➜ Reload; F12 DevTools shows DOM Invader panel
- Inject a canary (random marker e.g. xh9XKYlV): copy & inject manually, or use Inject URL params / Inject forms to auto-append to every query key/value or form field
- Search an empty canary to reveal ALL sinks regardless of exploitability (recon)
- Identifies controllable sinks in real time with context (attribute/HTML/URL/JS) and applied sanitization
- Use distinct non-common canary (avoid 'test') to prevent false positives


## Exploitation
- Web-messages: Messages sub-tab logs every window.postMessage() with origin/source/data; double-click to modify & resend; enable Postmessage interception ➜ Auto-mutate to auto-fuzz handler with canary payloads
- Prototype pollution (Settings ➜ Attack types): flags sources __proto__/constructor/prototype in URL/query/hash/JSON web-messages; Test opens PoC tab (obj.testproperty === 'DOM_INVADER_PP_POC'); Scan for gadgets bruteforces property names into sinks like innerHTML; Exploit button chains source+gadget+sink to alert
- DOM clobbering (Attack types): monitors created elements whose id/name collide with globals/form objects (e.g. <input name="location"> clobbers window.location)


## Escalation
- Gadget→sink chain found → auto-generated Exploit PoC triggering alert()
- Combine with Burp Repeater & Proxy to replay the request/response that produced the vulnerable state and craft final exploit URLs


## Bypasses
- Advanced settings: Remove CSP / X-Frame-Options to keep iframes workable during gadget scanning
- Scan techniques in separate frames to avoid __proto__ vs constructor interference
- Redirect prevention / Breakpoint before redirect to keep sink list from being lost on client-side redirect


## Payloads
```
Custom canary (Burp 2024.12 Canary settings: randomize or set custom string)
console.log(obj.testproperty) ➜ 'DOM_INVADER_PP_POC'
```


## Tools
- Burp Suite (built-in Chromium + DOM Invader extension)
- Burp Repeater / Proxy


## Notes
- Burp 2024.12+ Canary settings; settings split into Main / Attack Types / Misc / Canary
- Disable heavy sinks (eval, innerHTML) temporarily if they break page navigation
- Sources/sinks shown per browsing context — iframe vulns may need manual focus
- Export evidence via right-click panel ➜ Save screenshot


## Related
- DOM XSS
- client-side prototype pollution
- DOM clobbering
- postMessage / web-message vulnerabilities
