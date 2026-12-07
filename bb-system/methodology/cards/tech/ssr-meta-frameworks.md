# SSR Meta-Frameworks (Nuxt, SvelteKit, Remix/React Router, Vite)

`network-services-pentesting/pentesting-web/ssr-meta-frameworks.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/ssr-meta-frameworks.md)

> SSR meta-frameworks expose per-route data endpoints and framework headers that leak over-serialized data, bypass layout/loader authorization, and enable cross-user cache poisoning/deception.

## Fire when you see (fingerprints)
- Nuxt: <script type="application/json" id="__NUXT_DATA__"> tag, window.__NUXT__.config, _payload.json requests during client nav, devalue-encoded flat array
- SvelteKit: <route>/__data.json requests, x-sveltekit-invalidated query param, /_app/immutable/ asset paths, {"type":"skip"} / {"type":"data"} JSON entries
- Remix classic: ?_data=routes/parent/child URL param, window.__remixContext
- Remix/React Router Single Fetch: .data suffix (GET /a/b/c.data?_routes=root,...), turbo-stream encoding, window.__reactRouterContext
- React Router internal headers: X-React-Router-SPA-Mode, X-React-Router-Prerender, X-React-Router-Prerender-Data
- Vite dev server: GET /@vite/client (HMR), /@fs/ URLs in HTML, port 5173


## Detection
- Nuxt: grep __NUXT_DATA__ payload for emails/tokens/roles/internal URLs on authed and unauthed pages; look for _payload.json during navigation to find swr/isr/cache route rules
- Nuxt cache: load protected page as logged-in user, then GET /<page>/_payload.json with no cookies from another client; first user's data in response = session-blind cache
- Nuxt cache poisoning: GET /?/_payload.json with a cache buster first (CVE-2025-27415)
- SvelteKit: without session GET /<protected-route>/__data.json then add ?x-sveltekit-invalidated=01,001,... so only page node runs and layout guard is skipped; "type":"data" for page node = guard bypassed
- Remix/RR: request each ?_data=<route-id> or /<route>.data without session, compare to logged-in response; harvest route IDs from client route manifest / hydration context
- React Router headers: send X-React-Router-Prerender-Data / X-React-Router-SPA-Mode with cache buster first, only test cached key once uncached response shows header changes output
- Vite: GET /@fs/etc/passwd should be 403 when fs.allow/deny work; file content instead of 403 confirms bypass


## Exploitation
- Over-serialized SSR payload: pick/transform do not stop server fetching, so whole backend objects (full user objects, internal IDs, feature flags) land in the client payload
- Path-keyed payload cache (Nuxt 4 <4.5.1): shared cache keyed only by path serves one user's authenticated SSR data as a public _payload.json to others (GHSA-wm8w-6qjm-cv43)
- CDN query-ignoring cache poisoning: /?/_payload.json returns JSON payload cached as home page for all visitors (CVE-2025-27415)
- SvelteKit layout-guard skip: x-sveltekit-invalidated marks only page node to run, skipping +layout.server.js guard unless page calls await parent()
- Remix/RR direct loader invocation with attacker URL params/query for IDOR and injection against loaders
- React Router X-React-Router-Prerender-Data replaces loader data used to render HTML -> cache poisoning / stored XSS (CVE-2025-43865); X-React-Router-SPA-Mode:yes produces cacheable broken page (CVE-2025-43864)
- Express adapter URL reconstruction from Host/X-Forwarded-Host: pathname in apparent port part changes pathname seen by loaders/actions, affecting authz and cache keys (CVE-2025-31137)
- Exposed Vite dev server serves project source modules and arbitrary files via /@fs/<absolute path>, restricted only by fs.allow/fs.deny


## Escalation
- Serialized-data leak -> harvest tokens/roles/internal URLs -> authenticated API access
- Cache deception/poisoning -> cross-user data disclosure or stored XSS served to every visitor
- Loader IDOR -> cross-tenant data read -> injection into backend
- Vite /@fs file read -> grab .env, framework config, cloud credentials, /proc/self/environ -> credential-based pivot


## Bypasses
- Nuxt route-rule vs page-router normalization: percent-encode a letter in dynamic param (/users/%61dmin vs /users/admin) to bypass appMiddleware applied via routeRules (GHSA-6gq8-jgmh-3ffp)
- Nuxt case-variant app rules skip appMiddleware/redirect/rendering on mixed-case keys (GHSA-hxvh-4h3w-prp9); Nitro server rules skipped on case-variant paths (GHSA-vjh5-4x84-xrqp)
- SvelteKit Vercel adapter __pathname param rewrites path before routing while Vercel caches original path -> immutable-asset cache deception (GHSA-9pq4-5hcf-288c, patched 6.3.2)
- Vite CVE-2025-30208: trailing ?import&raw?? or ?raw?? strips separators past fs.deny check to raw-file loader
- Vite CVE-2025-32395: raw # in request-target (Node/Bun) bypasses deny check


## Payloads
```
GET /<page>/_payload.json  (no cookies)
GET /?/_payload.json
GET /<protected-route>/__data.json?x-sveltekit-invalidated=01
GET /a/b/c.data?_routes=root,routes/b,routes/c
/parent/child?_data=routes/parent/child
X-React-Router-Prerender-Data: <modified loader data>
curl -i "http://target:5173/@fs/etc/passwd?import&raw??"
curl -i --request-target "/@fs/<project-root>/#/../../../../../etc/passwd" http://target:5173
```


## Tools
- devalue (parse to decode __NUXT_DATA__)
- curl


## Notes
- Loader data endpoints are real callable routes; authorization living only in UI code or parent layout may not protect them
- Always send framework/internal headers with a cache buster first, only hit the cached key once the uncached response proves the header changes output
- server.host defaults to localhost; dev server exposure happens in containers, preview envs and temporary deployments
- A static route like /%61dmin returning 404 does NOT establish a route-rule bypass


## Related
- nextjs.md
- vuejs.md
- pentesting-web/cache-deception/index.html
- Cache Poisoning and Cache Deception
