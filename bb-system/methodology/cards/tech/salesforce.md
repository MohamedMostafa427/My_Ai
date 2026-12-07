# Salesforce Experience Cloud - Aura Guest-User Data Exposure & SOQL Injection

`network-services-pentesting/pentesting-web/salesforce.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/salesforce.md)

> Salesforce Experience Cloud (Lightning/Aura) sites expose a single Aura endpoint whose guest-user context can leak CRM objects/records, reach custom Apex methods, and be SOQL-injected.

## Fire when you see (fingerprints)
- Domains *.my.site.com, *.my.salesforce-sites.com, *.my.salesforce.com, *.vf.force.com (or custom domain referencing them)
- Endpoints /aura, /s/sfsites/aura, /sfsites/aura (optionally behind custom prefix /partners, /support)
- POST with invalid body returns aura:invalidSession
- Requests carry message, aura.context (framework UID + app), aura.token params; aura.token=undefined => guest user
- forceCommunity / siteforce:communityApp markup, bootstrap.js component references


## Detection
- POST invalid body to candidate Aura endpoints; aura:invalidSession confirms the endpoint
- getConfigData action returns apiNamesToKeyPrefixes listing accessible objects (names ending __c are custom)
- Send ' (single quote) in Apex params/search fields and watch for Apex query errors in Aura response


## Exploitation
- Proxy the site, resend a legit Aura POST to repeater, modify only the message param (keep others), URL-encode message (raw % errors)
- Boxcar up to 250 actions per request (~100 recommended)
- getItems action: fuzz entityNameOrId with custom/standard objects to dump records (max 2000; change sortBy or prefix - for descending to reach more)
- Call custom @AuraEnabled methods via apex://ControllerName/ACTION$methodName; controller/method names leak in bootstrap.js; get param names/types via /auraCmpDef with _def=markup://c:<Component>
- Apex runs in system context + 'without sharing' classes ignore sharing -> guest-reachable methods return records guest profile cannot read; swap in other users' record IDs
- SOQL injection in dynamic Database.query concatenation: inject ' OR Name LIKE '% to widen WHERE and dump all records / strip restrictions


## Escalation
- GraphQL controller (aura://RecordUiController/ACTION$executeGraphQL) bypasses 2000-record limit via cursor pagination; request totalCount to size exposure without dumping
- ListViewPicker getInitialListViews reveals Record List components -> /s/recordlist/<object>/Default may allow list/create/edit
- CMCAppController getAppBootstrapData -> admin page URLs
- Check self-registration (LoginFormController getIsSelfRegistrationEnabled/getSelfRegistrationUrl); register then re-run all checks authenticated
- Blind SOQL via LIKE wildcards: _ matches one char, % any; use growing _ runs to find secret length then substitute chars as an oracle


## Payloads
```
getConfigData: {"actions":[{"id":"123;a","descriptor":"serviceComponent://ui.force.components.controllers.hostConfig.HostConfigController/ACTION$getConfigData","params":{}}]}
getItems: descriptor ...selectableListDataProvider.SelectableListDataProviderController/ACTION$getItems params entityNameOrId:FUZZ, pageSize:100
executeGraphQL: aura://RecordUiController/ACTION$executeGraphQL with query uiapi{query{Account{edges{node{Name{value}}}totalCount,pageInfo{endCursor,hasNextPage}}}}
Apex call: apex://ControllerName/ACTION$methodName
SOQL widen: ' OR Name LIKE '%  -> WHERE Name LIKE '%' OR Name LIKE '%%'
```


## Tools
- AuraInspector (google/aura-inspector) - -u for guest context, -r + saved authed request for user context


## Notes
- String.escapeSingleQuotes() + bind variables stop quote injection but NOT LIKE wildcard abuse
- Guest defaults are stricter than authenticated - always re-test as a registered user


## Related
- SOQL injection
- IDOR / broken object-level authz
- GraphQL enumeration
