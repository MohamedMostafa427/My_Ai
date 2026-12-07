# Vue.js — XSS Sinks & SSR Parser Differentials

`network-services-pentesting/pentesting-web/vuejs.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/vuejs.md)

> Vue-specific client and SSR sinks (v-html, URL-bearing v-bind, dynamic attr/event names, untrusted templates, SSR attribute-name splitting) plus ecosystem bugs (vue-i18n prototype pollution, vue-router open redirect) yield XSS up to SSR RCE.

## Fire when you see (fingerprints)
- v-html, v-bind:/:href/:src, v-on:/@, :is dynamic component, v-bind="attrs" object spread in templates
- new Vue({el:...}) / createSSRApp / createApp runtime markers
- @vue/server-renderer SSR output (ssrRenderAttrs); vue-template-compiler / Vue.compile present
- vue-i18n $t()/t() usage, flat-JSON locale resolver
- vue-router $route.query.next / router.push / <router-link>
- Nuxt __NUXT_DATA__, _payload.json


## Detection
- Find reflection into v-html / v-bind URL attrs / :is / dynamic [attr]/[event] names
- SSR key-injection: send JSON key "x\rautofocus\ronfocus" through real input path, inspect RAW response bytes before hydration, check if CR survives intermediaries
- SSR lowercase-event test: attribute object {autofocus:'', onfocus:'alert(1)'} spread into v-bind="attrs", inspect raw HTML and load with scripting enabled
- vue-i18n: test __proto__ path in flat JSON (handleFlatJson({'__proto__.polluted':'yes'})) and $t() interpolation into v-html attribute context
- Confirm full-compiler vs runtime-only build (template compilation sink present?)
- Trace object property NAMES and values (not just values) into v-bind="object" / render-function props in source review


## Exploitation
- v-html raw HTML: <img src=x onerror=alert(1)> executes (script tags inert but active attributes fire)
- v-bind:href/src/xlink:href/formaction = javascript:alert(1) runs on follow
- v-on/v-bind dynamic names from attacker template → code in compiled render function
- SSR attribute-name splitting (@vue/server-renderer <=3.5.41): CR (U+000D) in object key passed blacklist; browser normalizes to LF splitting one name into several → zero-interaction XSS from CMS/form-builder/API/stored JSON spread
- SSR lowercase event (Vue 3 ssrRenderAttrs/isOn): onfocus not recognized by isOn() so rendered into server HTML from spread attrs
- Dynamic <component :is=userChoice> exposes unintended components
- Untrusted template in SSR (createSSRApp({template:userHtml})) runs on server → XSS escalates to RCE (vue-template-compiler CVEs)
- Legacy filters doing eval/new Function on user data (Vue.filter('run',code=>eval(code)))
- vue-i18n prototype pollution via __proto__ flat-JSON path → secondary gadget; escapeParameterHtml:true still yields executable markup when parameter lands in HTML attribute passed to v-html
- vue-router open redirect: window.location.assign($route.query.next) with unvalidated external scheme


## Escalation
- SSR untrusted template → full RCE on the server (vue-template-compiler)
- vue-i18n __proto__ pollution → chained gadget → code execution; or $t()→v-html → DOM XSS
- SSR attribute-name/CR splitting → zero-interaction stored XSS when object originates from CMS/API/stored JSON


## Bypasses
- SSR @vue/server-renderer attribute blacklist omitted carriage return (U+000D) — GHSA-g2v6-rqmx-r4w6, no patched version at publication
- isOn() predicate recognizes onClick but not lowercase onfocus → event handler reaches SSR HTML
- vue-i18n escapeParameterHtml:true escapes param as text but not when it lands in an HTML attribute reaching v-html (GHSA-x8qp-wqqm-57ph)
- SSR-only parser differential: client Vue uses setAttribute() which rejects CR keys; bug only triggers server-side


## Payloads
```
v-html='<img src=x onerror=alert(1)>'
v-bind:href='javascript:alert(1)'
<img v-bind:[userAttr]="payload">  (userAttr=onerror, payload=alert(1))
SSR key: {['x\rautofocus\ronfocus']:'alert(document.domain)'} → <input v-bind="attrs">
SSR: {autofocus:'', onfocus:'alert(1)'} spread into v-bind="attrs"
handleFlatJson({'__proto__.polluted':'yes'})
$t('warning',{payload:'alert(document.domain)'}) into v-html with message <img src=x onerror="{payload}">
createSSRApp({template:userProvidedHtml})  // SSR RCE
Vue.filter('run', code => eval(code))
```


## Tools
- DOMPurify (defense, to sanitize v-html)
- npm ci --ignore-scripts (supply-chain defense)
- source review for v-bind="object" key/value flow


## Notes
- <script> via innerHTML (v-html) is inert; active attributes (onerror) still fire
- Storing string alert(1) in a data property does NOT execute — dangerous condition is attacker-controlled template SOURCE
- vue-i18n patched first releases: 9.14.5, 10.0.8, 11.1.10
- Runtime-only build removes template-compilation RCE sink but not the underlying prototype-pollution source
- node-ipc (March 2022, pulled by Vue CLI) = transitive supply-chain RCE on dev machines


## Related
- pentesting-web/client-side-template-injection-csti.md
- network-services-pentesting/pentesting-web/ssr-meta-frameworks.md
- pentesting-web/open-redirect.md
- pentesting-web/deserialization/nodejs-proto-prototype-pollution/

