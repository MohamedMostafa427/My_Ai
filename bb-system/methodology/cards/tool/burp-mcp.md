# Burp MCP: LLM-Assisted Traffic Review

`pentesting-web/burp-mcp.md` · **tool** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/burp-mcp.md)

> Burp's MCP Server extension exposes intercepted HTTP(S)/WebSocket traffic and Collaborator to MCP-capable LLM clients so an agent can reason over real requests/responses for evidence-driven vuln discovery and report drafting.

## Fire when you see (fingerprints)
- Burp MCP Server BApp listening on 127.0.0.1:9876 (SSE endpoint, root path or /sse)
- Burp proxy on 127.0.0.1:8080
- mcp-proxy-all.jar stdio-to-SSE bridge
- MCP tools like get_proxy_http_history_regex, get_proxy_websocket_history_regex, send_http1_request, generate_collaborator_payload


## Detection
- curl -i --max-time 3 http://127.0.0.1:9876/ — healthy listener returns Content-Type: text/event-stream (timeout after headers expected for open SSE)
- Inside client run /mcp to list Burp tools
- If handshake fails on strict Origin/header checks, normalize via a Caddy reverse proxy


## Exploitation
- Install MCP Server from BApp Store; Extract server proxy jar
- Register with Codex (~/.codex/config.toml mcp_servers.burp) or Claude Code (claude mcp add -s project -t sse burpsuite http://127.0.0.1:9876/)
- Pair a proxied browser (Playwright/chrome-devtools MCP) pointed at --proxy-server=http://127.0.0.1:8080 with --ignore-https-errors/--accept-insecure-certs and --isolated to correlate DOM state with HTTP history
- WebSocket triage: get_proxy_websocket_history_regex (regex,count,offset) read-only search; replay via WebSocket Repeater (MCP tool cannot send/replay frames)
- OOB/SSRF validation: generate_collaborator_payload + send_http1_request replay (content + targetHostname/targetPort/usesHttps) + poll get_collaborator_interactions by payload ID
- Burp AI Agent extension: context-menu Analyze this request, 62 vuln classes, 53+ MCP tools exposed to external clients


## Escalation
- Evidence-driven authz testing: capture same workflow under two accounts, mutate one identifier at a time, track open/blocked/rejected/confirmed
- Distinguish server egress vs browser-side loading via Collaborator interaction source/headers; HTTP interaction supports a fetch, DNS-only does not


## Bypasses
- Caddy reverse proxy on :19876 rewrites Host/Origin to 127.0.0.1:9876 and strips User-Agent/Accept/Accept-Encoding/Connection to defeat Burp's strict SSE 403 handshake validation


## Payloads
```
claude mcp add -s project -t sse burpsuite http://127.0.0.1:9876/
codex mcp add burp -- java -jar /path/mcp-proxy-all.jar --sse-url http://127.0.0.1:9876
get_proxy_websocket_history_regex regex='(?i)(subscribe|room|tenant|objectId)' count=20 offset=0
curl -i --max-time 3 http://127.0.0.1:9876/
```


## Tools
- Burp MCP Server (PortSwigger BApp)
- mcp-proxy-all.jar
- Caddy
- Codex CLI / Gemini CLI / Claude CLI / Ollama / LM Studio backends
- Playwright MCP, chrome-devtools-mcp, OpenBurp
- burp-mcp-agents (prompt pack + launchers), burp-ai-agent


## Notes
- MCP tool requests may NOT appear in Proxy > HTTP history — use proxied browser/Repeater when request/response must be observable/editable/retained as evidence
- --isolated protects profile state but is NOT a security sandbox: controller can still access authenticated sessions in the test browser and Burp MCP can expose sensitive data
- A redirect or successful tool call is not proof if the claimed state change is downstream — confirm final application state
- Operational caution: cloud backends may exfil session cookies/PII unless privacy mode (STRICT/BALANCED) enforced; prefer local models for sensitive traffic; Burp AI Agent keeps SHA-256 integrity-hashed JSONL audit log


## Related
- postmessage-vulnerabilities/README.md
- hacking-jwt-json-web-tokens.md
- websocket-attacks.md
- ssrf-server-side-request-forgery/
- AI/AI-MCP-Servers.md
