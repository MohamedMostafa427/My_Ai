# JBoss / WildFly / EAP Enumeration & Deserialization

`network-services-pentesting/pentesting-web/jboss.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/jboss.md)

> Fingerprint and attack JBoss AS, WildFly and EAP management consoles, JMX/EJB invoker servlets, and the HTTP Invoker readonly body-deserialization path (CVE-2017-12149) that yields pre-auth Java deserialization RCE.

## Fire when you see (fingerprints)
- Exposed paths: /admin-console/, /jmx-console/, /management/, /web-console/, /web-console/ServerInfo.jsp, /status?full=true
- Legacy invoker paths: /web-console/Invoker, /invoker/JMXInvokerServlet, /restricted/JMXInvokerServlet, /invoker/EJBInvokerServlet, /invoker/readonly
- WildFly/EAP management on TCP 9990: /console and JSON API at /management
- HTTP 401 with Digest challenge on /management indicates auth required (WildFly/EAP)
- Default app port 8080 for invoker servlets
- Server/version banners distinguishing JBoss AS 5.x/6.x (ships HTTP invoker) vs EAP 6/7 (does not ship HTTP invoker)


## Detection
- Enumerate version, enabled roles, accessible operations before any authenticated check; test auth rather than assuming default password
- WildFly/EAP read-only probe: GET /management?operation=attribute&name=server-state -> look for successful read and state 'running'; 401+Digest = auth required
- Loading /console does NOT prove management ops are authorized — confirm with a read-only attribute read
- Safe deserialization-invoker check: POST a harmless serialized java.util.ArrayList with Content-Type: application/octet-stream to /invoker/JMXInvokerServlet/, /invoker/EJBInvokerServlet/, /invoker/readonly — 200 or 500 with body containing both 'JBoss' and 'ClassCastException' means the server deserialized before rejecting the type (positive = gadget payload will be deserialized)
- Search engines may index management endpoints e.g. inurl:status EJBInvokerServlet (in-scope only)


## Exploitation
- CVE-2017-12149: /invoker/readonly HTTP Invoker ReadOnlyAccessFilter deserializes POST body without class restriction -> pre-auth RCE via gadget chain (ysoserial) on JBoss AS 5.x/6.x
- JMX/EJB invoker servlets transport serialized invocations to MBeans or EJB/JNDI services -> powerful management ops if exposed/weakly protected
- WildFly/EAP: with authorized creds, GET /management?recursive=true inventories deployed apps, config, datasources
- A management role with deployment permission can add+deploy a WAR via HTTP POST to /management (web-shell deploy) — do not infer deploy access from a read


## Escalation
- Confirmed body-deserialization -> send ysoserial gadget-chain payload to the same invoker path for RCE
- Authorized management + deployment role -> POST/deploy malicious WAR for web-shell/RCE
- Read-only management read -> full config/datasource/credential inventory


## Payloads
```
curl -i 'http://target:9990/management?operation=attribute&name=server-state'
curl --digest -u 'user:password' 'http://target:9990/management?recursive=true'
POST serialized ArrayList (rO0ABXNyABNqYXZhLnV0aWwuQXJyYXlMaXN0... base64) with Content-Type: application/octet-stream to /invoker/JMXInvokerServlet/ , /invoker/EJBInvokerServlet/ , /invoker/readonly ; grep response for JBoss + ClassCastException
```


## Tools
- ysoserial (gadget chains)
- curl --digest for EAP management API


## Notes
- Red Hat mitigation for CVE-2017-12149: <url-pattern>/*</url-pattern> security constraint in web.xml of http-invoker.sar, or remove that SAR
- EAP 6 and 7 do not ship the HTTP invoker
- Available admin paths vary by JBoss generation and configuration
- Use active exploitation (JexBoss etc.) only with explicit authorization and after verifying product/version


## Related
- pentesting-web/deserialization/ (Java deserialization basics, ysoserial gadget chains)
