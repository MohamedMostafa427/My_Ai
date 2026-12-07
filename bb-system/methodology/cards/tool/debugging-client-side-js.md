# Debugging Client-Side JavaScript (DOM XSS tracing)

`pentesting-web/xss-cross-site-scripting/debugging-client-side-js.md` · **tool** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/debugging-client-side-js.md)

> A Chrome DevTools workflow for finding and confirming DOM XSS: persist debugger pauses with Local Overrides, break on DOM subtree/attribute modifications to trace a marker back to its sink, and replace fetch/XHR responses locally to test how a field reaches the DOM.

## Fire when you see (fingerprints)
- Client-side analysis task where reloads wipe debugging state
- Suspected DOM XSS: a controlled source (URL param, fragment, postMessage, API field) that may reach a DOM sink
- SPA that renders fetch()/XHR response fields into the DOM rather than reading the URL directly
- Pages using Trusted Types (CSP) — candidate sink-violation breakpoints


## Detection
- Drop a unique marker (e.g. ht-canary-7) into a URL param/fragment/message and search the live Elements DOM for it (not View Source, which misses JS-created nodes)
- Set the breakpoint BEFORE repeating the action that produces the marker
- If a value is rendered from an API field, inspect Network > Fetch/XHR Response + Initiator stack to find the request and consuming code


## Exploitation
- Add `debugger;` to a persisted local copy so the pause survives reloads
- Local Overrides: DevTools > Sources > Overrides, pick an empty folder, right-click the script > Override content / Save for overrides, add debugger;, reload
- Break on DOM writes: right-click the existing PARENT element in Elements > Break on > Subtree modifications (for content), or Break on > Attribute modifications on the element itself (a subtree bp does not catch the element's own attribute changes)
- At the pause, read Call Stack + Scope to find the writer and the value reaching the sink; use Event Listener Breakpoints when no DOM write is yet visible
- Conditional line breakpoint e.g. typeof value==='string' && value.includes('ht-canary-7') to skip unrelated calls; logpoints record without pausing
- Trusted Types: Sources > CSP Violation Breakpoints > Sink Violations pauses at a rejected write to inspect value + stack
- Trace API->DOM: Sources > XHR/fetch Breakpoints with a URL substring (pauses at request start, not response consumption — walk call stack to the handler); then Network > Override content to replace only the candidate field with a marker while keeping JSON valid


## Escalation
- Confirm a real exploitable XSS only after: (a) trace marker to a script-capable sink context, then (b) deliver the same marker through a REAL input path (not a local override) and verify execution
- Chrome cannot create a Local Override from a source-mapped file — the browser runs the deployed JS; use mapped source for breakpoints but inspect the actual Network response


## Payloads
```
debugger;
typeof value === 'string' && value.includes('ht-canary-7')  // conditional breakpoint
```


## Tools
- Chrome DevTools (debugger; statement, Local Overrides, DOM breakpoints, XHR/fetch breakpoints, Event Listener breakpoints, CSP Violation/Sink Violation breakpoints, logpoints)
- DOM Invader (automated source-to-sink tracing)


## Notes
- Key caveat: a local response edit by itself is NOT an exploitable XSS finding — it is a tracing aid; attacker must control the real source
- Overrides affect only your local browser profile and persist across reloads while enabled


## Related
- dom-xss.md
- dom-invader.md
- PortSwigger DOM-based XSS
