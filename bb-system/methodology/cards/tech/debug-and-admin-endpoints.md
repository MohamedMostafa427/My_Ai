# Exposed Debug, Metrics and Admin Endpoints

`network-services-pentesting/pentesting-web/debug-and-admin-endpoints.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/debug-and-admin-endpoints.md)

> Unauthenticated profiling/monitoring/admin HTTP handlers (Go pprof/expvar, Envoy admin, Prometheus, Consul) leak process args, internal hosts, configuration and credentials — and some enable SSRF or RCE.

## Fire when you see (fingerprints)
- Go: /debug/pprof/, /debug/pprof/cmdline, /debug/vars (expvar JSON with cmdline+memstats) served from DefaultServeMux, often port 6060
- Envoy/Istio admin: /server_info, /config_dump, /clusters, /certs — example bind 127.0.0.1:9901; Istio sidecar 15000 (internal), 15020/15090 external
- Prometheus: /api/v1/status/buildinfo, /api/v1/status/flags, /api/v1/status/config, /api/v1/targets, /metrics — port 9090; blackbox exporter 9115, snmp exporter
- Consul: /v1/agent/self, /v1/catalog/services, /v1/kv/?keys — port 8500
- GET to Envoy mutation handler returns HTTP 400 (consistent with /quitquitquit etc.)
- Endpoints frequently on a different port or vhost than the app


## Detection
- Sweep base + every vhost under root and app context path for the endpoint list: for p in /debug/pprof/ /debug/vars /metrics /server_info /config_dump /clusters /api/v1/status/buildinfo /api/v1/targets /api/v1/status/flags /v1/agent/self '/v1/kv/?keys'; do curl -sk -o /dev/null -w '%{http_code} %{size_download}' $BASE$p; done
- expvar: curl $BASE/debug/vars | jq '.cmdline, (keys)' — grep cmdline for flag secrets, custom vars for backend hosts/queues/flags
- Envoy: curl /server_info, /config_dump?include_eds, /clusters
- Prometheus: /api/v1/targets gives scrape URLs (internal host:port list); /api/v1/status/flags shows if --web.enable-admin-api / --web.enable-lifecycle on; grep /metrics labels for url|host|user|path|db
- Consul: /v1/agent/self → .Config/.DebugConfig runtime config; /v1/kv/<key> value base64-decoded for creds
- Also reach all of these via SSRF


## Exploitation
- Info disclosure: cmdline secrets, internal host maps, upstream cluster addresses, TLS certs, routing/auth filter config, scrape target lists, Consul KV app config + credentials
- Blackbox/SNMP exporter SSRF: exporter takes target from URL param → make it request arbitrary internal endpoints; debug=true returns probe log confirming internal reachability
- Prometheus admin APIs (if --web.enable-admin-api): /api/v1/admin/tsdb/* snapshot & series deletion; --web.enable-lifecycle: HTTP reload/shutdown
- Consul RCE via script checks: PUT /v1/agent/check/register with Args+Interval runs a command (requires -enable-script-checks, HTTP API reach, and node:write/service:write registration permission)
- Envoy state-changing POST handlers (/quitquitquit, /healthcheck/fail, /drain_listeners, /logging, /runtime_modify) — DESTRUCTIVE, reference only, never send to production


## Escalation
- /api/v1/targets scrape URLs or Envoy /clusters host addresses → ready internal host:port list for SSRF and lateral movement
- Blackbox exporter SSRF → pivot to other internal admin endpoints (e.g. probe Consul /v1/agent/self)
- Consul KV / Prometheus label credentials → authenticate to internal services
- Consul script-check registration → RCE on the agent host


## Bypasses
- config_dump redacts private_key/password only for strongly-typed protobuf; deprecated untyped fields may leak unredacted
- Prometheus status/config hides documented-secret fields but creds embedded in URLs/labels remain visible
- ACLs-disabled Consul needs no token; a token existing does not itself grant node:write/service:write


## Payloads
```
curl -s $BASE/debug/vars | jq '.cmdline, (keys)'
curl -s $BASE/config_dump?include_eds -o config_dump.json
curl -s $BASE/api/v1/targets | jq -r '.data.activeTargets[].scrapeUrl'
curl -s 'http://<host>:9115/probe?target=http://127.0.0.1:8500/v1/agent/self&module=http_2xx&debug=true'
curl -s $BASE/v1/kv/<key> | jq -r '.[0].Value' | base64 -d
PUT /v1/agent/check/register  {"ID":..,"Name":..,"Args":[..],"Interval":..}  (Consul script-check RCE)
```


## Tools
- curl + jq
- nmap (port/vhost discovery for side ports 6060/9901/15000/9090/9115/8500)


## Notes
- GET-returns-400 is consistent with an Envoy mutation handler but a proxy/app can also return 400 — not definitive
- Confirm Consul check settings in DebugConfig only via /v1/agent/self; read access does not prove registration permission
- Most exporters talk to one preconfigured instance (no SSRF); only param-target exporters (blackbox, snmp) are SSRF primitives


## Related
- Exposed Go pprof (4000-10080-pentesting-tidb.md)
- spring-actuators.md
- werkzeug.md
- 2375-pentesting-docker.md
- 9200-pentesting-elasticsearch.md
- 5984-pentesting-couchdb.md
- ssrf-vulnerable-platforms.md (blind SSRF canaries)
- Kubernetes unauthenticated access (HackTricks Cloud)
