# Triggers — the fingerprint → technique router

The trigger engine turns **observables** into **loaded techniques**, automatically, the moment the target's stack or a feature shape becomes visible. It is the same pattern as a mature attack-arsenal routing table: a lead with a ladder attached, fired on sight.

- **Mechanism doc:** this file (how matching works).
- **Data:** [`../methodology/TRIGGERS.md`](../methodology/TRIGGERS.md) — the 120-row table (fingerprint → card).
- **Cards:** `../methodology/cards/{vuln,tech,tool}/<slug>.md`.

## How a trigger fires

```
fingerprint(surface) ─▶ observables[]{where, signal, value}
                              │
                              ▼  match against TRIGGERS.md "Fire when you see…"
                        matched cards[]
                              │
                              ▼  fetch_card(slug)
                        card.Fingerprints  (full set) ─ confirm the match is real
                        card.Detection     ─ hypotheses
                        card.Exploitation/Escalation ─ the ladder
```

## Doctrine (inherited from the system prompt)

1. **Match on sight, no permission.** Any observable that matches → open the card *before* generating hypotheses. The operator never has to remember a technique exists.
2. **The card feeds hypotheses, never findings.** It is cross-target knowledge. It becomes a finding only after it's demonstrated on *this* target and passes the 8-gate. Never cite a card as evidence; never carry another target's severity across.
3. **Fingerprints are observables, not vibes.** A header value, cookie name, param shape, version banner, error string, URL/response form. If you can't point at the signal in a response, it isn't a match.
4. **Write back always.** Fire a technique → append the outcome to the card's results and to engagement memory: `confirmed` / `refuted` / `blocked-by-control` + evidence ref. Refutations are first-class and never deleted.

## Observable taxonomy (what `fingerprint` emits)

| Class | Examples | Routes toward |
|---|---|---|
| **Response headers** | `Server:`, `X-Powered-By:`, `Via:`, CSP, `Set-Cookie` flags | tech cards, CSP-bypass, cookies, cache |
| **Cookie names** | `laravel_session`, `JSESSIONID`, `csrftoken`, `connect.sid` | framework tech cards, CSRF, session |
| **Param / body shape** | `?id=`, `?url=`, `?file=`, `{"role":…}`, `?callback=` | IDOR, SSRF, LFI, mass-assignment, XSS |
| **Version banners** | `nginx/1.x`, `PHP/8.x`, `Next.js`, actuator paths | server/middleware + framework cards |
| **Bundle strings** | `sourceMappingURL`, `createServerReference`, `grpc-web`, `new WebSocket(` | Next.js actions, gRPC-Web, websocket, source-map leak |
| **Error shapes** | template stack trace, SQL error, `User not found` oracle | SSTI, SQLi, IDOR oracle |
| **URL / route forms** | `/install/`, `/setup/`, `/actuator/`, `/graphql` | installer abuse, Spring, GraphQL |
| **Feature shapes** | upload field, webhook URL field, password-reset, OAuth redirect | file-upload, webhook forgery, reset-password, OAuth |

## Index hygiene

`TRIGGERS.md` is the routing surface — keep it scannable: one row per card, the single most distinctive fingerprint in the "Fire when you see…" cell, full sets in the card. When the corpus grows, collapse remediated/irrelevant rows into digests rather than letting the table sprawl; the full register is always the cards + `knowledge/raw/`.

## Delegation caveat

Built-in exploration agents are **blind to this doctrine**. Never delegate trigger-matching to them. Paste the relevant rows into the sub-agent prompt, require raw observables back, and run the match yourself (see [subagents.md](subagents.md#blindness--trigger-matching)).
