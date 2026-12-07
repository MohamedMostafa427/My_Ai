# Browser & login-with-browser

The browser operator drives a real Chrome session (via the Claude-in-Chrome tool family) for surfaces an HTTP client can't reach: **authenticated, JS-rendered, and client-side**. It is the implementation of `browser_session` and `login_with_browser` in the [function registry](functions.md).

## When to use the browser (not raw HTTP)

- **Client-side execution classes** — DOM-XSS, `postMessage`, CSP behaviour, clickjacking, service-worker registration, WASM/DOM pivots. These only manifest in a real DOM/JS runtime.
- **SPA mining** — routes, lazy-loaded modules, `postMessage` handlers, WebSocket event names, GraphQL/gRPC paths, feature flags that exist only after the bundle runs.
- **Authenticated-only flows** — anything behind login: account settings, cart/checkout, support, admin.
- **Visual proof** — screenshot/GIF evidence for client-side findings.

For pure request/response work (access-control, injection into server sinks, header attacks), prefer the HTTP client + Repeater — it's faster and cleaner evidence.

## login-with-browser

The flow that establishes and reuses an authenticated session under controlled accounts:

```
login_with_browser(site, controlled_creds):
  1. tabs_context → create a fresh tab (never reuse a prior session's tab/IDs)
  2. navigate(login_url)
  3. form_input(username, password)         # controlled account only
  4. if SSO / 2FA / CAPTCHA step-up:
         → hand the step to the human operator (do not attempt to defeat it)
  5. confirm authenticated state (read a logged-in marker)
  6. capture the session; keep the proxy in the loop
  → session   # hunters + validator now operate browser_session-scoped
```

- **Two controlled accounts** for any cross-boundary test — attacker tab and victim tab are both yours.
- **Proxy stays on** through the browser so every authenticated request is captured as evidence.
- Reuse the session across hunters for the engagement; re-auth when it expires.

## Hard safety rules (floor, browser-specific)

1. **Never trigger native dialogs.** `alert()` / `confirm()` / `prompt()` / `beforeunload` **freeze the automation channel** and the extension stops receiving commands. Prove DOM-XSS with a **benign DOM marker** or `console.log` + `read_console_messages`, never `alert()`.
2. **Never click destructive controls** — delete, purchase/pay, send, deactivate, or anything irreversible or state-corrupting. If a PoC seems to require it, stop and surface to the operator.
3. **Controlled accounts only**, proxy always on, scope always checked before navigate.
4. **Capture, don't dump** — one redacted record proves access; screenshot it and stop.
5. **No availability impact** — no automated hammering, no dialog loops.

## Evidence capture

- `gif_creator` for multi-step client-side PoCs (capture a few frames before/after each action; name the file meaningfully, e.g. `dom-xss-support-widget.gif`).
- screenshots at the benign-proof moment (DOM marker visible / console line logged).
- console logs via `read_console_messages` (filter with a pattern), network via `read_network_requests`.

## Rabbit-hole brake

If browser calls fail 2–3 times, the extension stops responding, elements don't react, or a dialog fires: **stop**, report what was attempted and the error, and ask the operator how to proceed. Do not retry the same failing action or wander unrelated pages.
