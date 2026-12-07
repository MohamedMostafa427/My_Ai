# ServiceNow Public ACL / Widget & Table API Data Exposure and Red-Team Chains

`network-services-pentesting/pentesting-web/servicenow.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/servicenow.md)

> ServiceNow instances issue anonymous sessions and often expose Service Portal widgets and the Table REST API with weak/public ACLs, giving cross-table data read, count-based inference oracles, and (post-auth) Glide-script role escalation, persistence, credential dumping, and MID-server pivots.

## Fire when you see (fingerprints)
- Host *.service-now.com
- Paths /login.do, /api/now/sp/widget/<id>, /api/now/table/<table>, /stats.do, /xmlhttp.do
- Cookie JSESSIONID and g_ck token used as X-UserToken header
- oauth_redirect.do SSO redirect flow
- Table names sys_user, incident, kb_knowledge, cmn_department, oauth_entity, cmdb_ci, sc_cat_item
- Built-in widgets ticket-attachments, kb-article-page, kb-search, widget-simple-list


## Detection
- GET /login.do, keep JSESSIONID cookies, extract g_ck for X-UserToken -> reuse anonymous session for all probes
- POST /api/now/sp/widget/<WIDGET_ID> with X-UserToken + JSESSIONID and {"payload":{"start":0,"end":1}}
- Abuse widget-simple-list as generic table oracle: POST /api/now/sp/widget/widget-simple-list?t=<table>&f=<field>
- Test Table REST API separately: curl /api/now/table/sys_user?sysparm_limit=1 with anon token
- Check public /stats.do
- Enumerate custom widget IDs (not just defaults) with same anon session
- snowpick automates bootstrap/discovery/enumeration


## Exploitation
- Anonymous widget/Table-API reads of high-value tables (sys_user.email, incident.number, kb_knowledge.short_description, oauth_entity.name)
- Count-only responses = blind inference oracle: vary filterText/prefixes/boolean predicates, compare record_count to infer protected data incrementally
- Post-auth role escalation via Glide-script primitives (User Criteria, transforms, reports, workflows, business rules, scheduled scripts running as system)
- Insert into sys_user_has_role as reusable privilege-write primitive
- Credential recovery: CredentialTestAjax.testCredential via /xmlhttp.do decrypts discovery_credentials; LDAP Password2 getDecryptedValue via client-callable Script Include


## Escalation
- catalog_admin -> user_criteria_admin -> action_designer -> admin (scripted Not Available For user criterion via uc_item_diagnostics.do, then Workflow Studio script step as system)
- import_admin via machine identity: active sys_transform_map run_script=true triggered by import-table row insert -> grant action_designer, clear web_service_access_only
- sn_cmdb_editor -> CMDB360 report-builder Execute Now -> script assigns business_rule_admin
- Persistence: business rule on low-frequency event recreates deleted account/roles; sysauto_script scheduled job fileless Glide C2 via sn_ws.RESTMessageV2 + eval
- MID server pivot: JAR upload + JavascriptProbe, or ecc_queue Command insert -> OS command exec; decrypt tenant creds via CredentialsProviderFactory.getCredentialByID / CyberArk REST Message
- Adaptive Authentication policy manipulation to add controlled user to allow policy and bypass source-IP restriction


## Bypasses
- Role inherits admin indirectly via sys_user_role_contains -> bypasses ServiceNow privileged-role alert (MDSec)
- autoSysFields(false) + set sys_created_by/sys_updated_on to misleading values (record-history evasion)
- Impersonation session survives deletion of originating account
- Machine identity account rejects login.do but works via REST API
- CredentialTestAjax backend path works even when record form does not expose Test Credential button


## Payloads
```
POST /api/now/sp/widget/widget-simple-list?t=incident&f=number
curl -s 'https://target.service-now.com/api/now/table/sys_user?sysparm_limit=1' -H 'X-UserToken: <g_ck>' -H 'Cookie: JSESSIONID=<sess>'
POST /xmlhttp.do  sysparm_processor=CredentialTestAjax&sysparm_scope=global&sysparm_name=retrieveData&sysparm_credSysId=<sys_id>
ecc_queue insert: agent=mid.server.MID01, topic=Command, payload=<parameters><parameter name='name' value='whoami'/>...
snowpick -target target.service-now.com -table-api
sn_cc.StandardCredentialsProvider().getCredentialByID()
g.password.getDecryptedValue() over ldap_server_config
```


## Tools
- snowpick (BishopFox) - distinguishes exposed vs count_oracle, bounded evidence, flags /stats.do
- now_dumpcred_poc.py (Tw1sm) - Discovery credential dump
- now_ldap_dumpcred_poc.py (Tw1sm) - LDAP Password2 dump
- Burp (inspect oauth_redirect.do flow)


## Notes
- Core issue is usually weak/public ACLs reached through widget or Table API, not a single CVE
- display_value null but positive count = table reachable, wrong field or field-level ACL differs
- External-vault (CyberArk) discovery creds were NOT recovered by the CredentialTestAjax PoC
- Prefer bounded evidence: record_count + minimal sample + reproducible request, do not bulk-export
- Defender signals: anonymous requests to /api/now/sp/widget/* and /api/now/table/*, systematic t/f/filterText variation, public /stats.do


## Related
- pentesting-web
- Table REST API
- Service Portal widget API
