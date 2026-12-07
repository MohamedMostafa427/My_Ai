# React XSS Sinks and Escaping Model

`network-services-pentesting/pentesting-web/react.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/react.md)

> React auto-escapes text and ordinary attribute data bindings, but leaves well-defined escape hatches — dangerouslySetInnerHTML, javascript: URLs, ref DOM writes, user-controlled props objects and SSR state blocks — that are the XSS sinks to test.

## Fire when you see (fingerprints)
- JSX-built DOM; React runtime in JS bundles
- DevTools rendered attribute shows 'React has blocked a javascript: URL as a security precaution.' (indicates React 19 URL sanitizer)
- Components rendering Markdown, rich-text editor output, CMS content, or API-returned HTML
- SSR app embedding initial state as JSON inside a <script> block
- Bundle strings: dangerouslySetInnerHTML, __html, createRef, findDOMNode, ref.current
- props/settings objects built from backend JSON passed to React.createElement / JSX spread


## Detection
- Black-box: find every feature that keeps formatting (bold/links/images/embeds) and send event-handler payloads raw, inside Markdown, and directly to the API bypassing the client editor
- Store javascript:alert(document.domain) in every URL-like field (website, avatar, return URL, social links, custom buttons) and click the rendered link; inspect rendered attribute in DevTools
- Grep JS bundles for innerHTML, outerHTML, insertAdjacentHTML, document.write near ref.current (or findDOMNode in old builds)
- When an API accepts a settings/custom-attributes object, add unexpected keys (dangerouslySetInnerHTML, href) or send an object where a string is expected and see if stored/returned
- Check SSR <script> state block for whether a stored value containing </script> closes the script


## Exploitation
- dangerouslySetInnerHTML={{__html: value}} — React does not sanitize; untrusted data is direct XSS (Markdown/rich-text/CMS/API-HTML renderers)
- javascript: URL in href/src/action/formAction — React escapes markup but an escaped javascript:alert(1) stays a javascript: URL and runs on click
- Direct DOM via refs: ref.current.innerHTML = value bypasses React escaping -> DOM XSS (also outerHTML/insertAdjacentHTML/document.write, old findDOMNode)
- User-controlled props object: inject a dangerouslySetInnerHTML prop via JSON into createElement(tag, userPreferences) or <div {...userPreferences}/>
- SSR serialized state: stored value with </script> breaks out of JSON script block when built with plain JSON.stringify()
- Values passed to window.location/window.open outside React are normal DOM XSS sinks in every React version


## Escalation
- benign DOM marker -> alert(document.domain) proof of execution in victim context


## Bypasses
- React 16.9-18: javascript: URLs only warn in development, not blocked -> run in production on click
- React 19 URL sanitizer only matches javascript: scheme, ignores data: URLs (e.g. iframe src), and only protects attributes rendered BY React — not values passed to browser APIs
- React 19 check ignores leading C0 control chars/spaces and tabs/newlines inside the scheme (like the URL parser)
- If dangerouslySetInnerHTML content is DOMPurify-sanitized, fall back to sanitizer bypasses


## Payloads
```
dangerouslySetInnerHTML -> <img src=x onerror=alert(1)>
javascript:alert(document.domain) in a URL-bearing attribute field
ref.current.innerHTML = value (DOM XSS)
{"dangerouslySetInnerHTML": {"__html": "<img src=x onerror=alert(document.domain)>"}} injected into a props/settings object
</script> in SSR-serialized stored state
```


## Tools
- Browser DevTools (inspect rendered attribute)
- DOMPurify (as the thing to bypass)


## Notes
- React text/attribute data binding blocks new markup/attributes but does NOT make URL-bearing attributes safe
- React elements cannot be injected via JSON — $$typeof is a Symbol, unrepresentable in JSON — so risk is in props, not fake elements; props injection needs an app-supplied childless element
- A blocked javascript: URL in DevTools is consistent with React 19 but does not prove app version or protect URLs handled outside React


## Related
- nextjs.md (Server Actions, RSC, middleware, cache; client-side vuln example)
- dom-xss.md
- svg-sanitizer-bypasses.md / XSS sanitizer bypasses
- React Server Components / Server Actions abuse CVE-2025-55182
- ssr-meta-frameworks.md (Remix / React Router framework mode)
- SSR serialized state inside <script> blocks
