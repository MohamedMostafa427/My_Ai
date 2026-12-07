# Telerik UI ASP.NET AJAX Unsafe Reflection (CVE-2025-3600)

`network-services-pentesting/pentesting-web/telerik-ui-aspnet-ajax-unsafe-reflection-webresource-axd.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/telerik-ui-aspnet-ajax-unsafe-reflection-webresource-axd.md)

> Pre-auth unsafe reflection in the Telerik UI for ASP.NET AJAX Image Editor cache handler (WebResource.axd?type=iec) instantiates an attacker-named .NET type, giving universal DoS and often pre-auth RCE via app-specific gadgets.

## Fire when you see (fingerprints)
- URL/handler path Telerik.Web.UI.WebResource.axd present (GET returns non-404/403 when wired)
- web.config handler mapping: <add path="Telerik.Web.UI.WebResource.axd" type="Telerik.Web.UI.WebResource" .../>
- Telerik.Web.UI.dll in app; versions 2011.2.712 through 2025.1.218 vulnerable (fixed 2025.1.416)
- Query params type=iec, dkey=1, prtype= (Image Editor cache handler)
- Legacy type=rau handler often present in same assembly (shared Telerik.Web.UI.dll)
- Common on Sitecore XP and other enterprise IIS/ASP.NET apps even when no Telerik strings on / or login page


## Detection
- GET /Telerik.Web.UI.WebResource.axd and check for non-404/403 response to confirm handler wired
- curl -skI https://target/Telerik.Web.UI.WebResource.axd ; curl -sk '.../Telerik.Web.UI.WebResource.axd?type=iec'
- rg -n 'Telerik\.Web\.UI\.WebResource\.axd|Telerik\.Web\.UI\.WebResource' web.config **/*.config
- Fingerprint exact DLL version via legacy type=rau tooling (CVE-2019-18935.py -t -v <YEAR>) brute loop 2011..2025 to recover Telerik.Web.UI, Version=
- Compare recovered version against vulnerable range (2011.2.712-2025.1.218) vs fixed 2025.1.416+; rau absence is inconclusive (iec may still be exposed)


## Exploitation
- Core primitive: prtype supplies an assembly-qualified type name -> Type.GetType() resolves it -> Activator.CreateInstance() runs its public parameterless constructor BEFORE the ICacheImageProvider cast / download-key validation (ctor side effects already executed even on rejection)
- Trigger requires type=iec, dkey=1, prtype=<AssemblyQualifiedType>; prtype must be assembly-qualified or resolvable in current AppDomain
- Universal pre-auth DoS: instantiate System.Management.Automation.Remoting.WSManPluginManagedEntryInstanceWrapper (PowerShell) whose finalizer disposes an uninitialized handle -> unhandled exception on GC -> IIS worker (w3wp) crash/recycle
- Escalate to RCE by hunting target-specific gadget constructors/static initializers reachable from a parameterless ctor


## Escalation
- Ctors that read Request query/body/cookies/headers and (de)serialize (e.g. Sitecore ctor chain -> GetLayoutDefinition() reads HTTP body 'layout' and JSON.NET deserializes)
- Ctors that load/deserialize config or blobs from disk (coerce if you can write to those paths via uploads/temp/data dirs)
- Ctors performing app ops: reset state, toggle modules, terminate processes
- Ctors/static ctors registering insecure AppDomain.CurrentDomain.AssemblyResolve handlers that build DLL paths from args.Name without sanitization
- Force AssemblyResolve: request a non-existent type to invoke registered resolvers, with traversal-laden assembly name to load attacker-planted DLL
- Finalizers with destructive side effects (fixed-path file deletes) -> local privesc with link-following/predictable paths
- Full Sitecore XP chain: (1) pre-auth load insecure resolver via GET /-/xaml/Sitecore.Shell.Xaml.WebControl, (2) plant malicious DLL in probed dir, (3) CVE-2025-3600 with non-existent type + traversal assembly name -> RCE as IIS worker


## Bypasses
- type=rau absence does not rule out iec exposure
- Handler often reachable even when no Telerik strings appear on default HTML / login pages (e.g. Sitecore)
- WAF/rewrites on the path can be the only control; validation of prtype is absent pre-patch


## Payloads
```
GET /Telerik.Web.UI.WebResource.axd?type=iec&dkey=1&prtype=Namespace.Type, Assembly
...&prtype=System.Management.Automation.Remoting.WSManPluginManagedEntryInstanceWrapper,+System.Management.Automation,+Version%3d3.0.0.0,+Culture%3dneutral,+PublicKeyToken%3d31bf3856ad364e35  (universal DoS)
prtype resolver trigger: This.Class.Does.Not.Exist, watchTowr
GET /Telerik.Web.UI.WebResource.axd?type=iec&dkey=1&prtype=watchTowr.poc,+../../../../../../../../../watchTowr  (coerce resolver to load planted DLL)
```


## Tools
- CVE-2019-18935.py (legacy RAU tooling, version fingerprinting)
- rg (ripgrep)
- curl


## Notes
- Fix: upgrade to 2025.1.416+ (applies checks before instantiation), or remove/lock the handler, strictly allowlist prtype server-side
- DFIR: hunt requests to WebResource.axd with type=iec and odd prtype, failed type loads, AssemblyResolve events, sudden w3wp crashes/recycles
- Do NOT run destructive DoS validation on production (floor: no availability impact)


## Related
- iis-internet-information-services.md (IIS post-exploitation, .NET key extraction, in-memory loaders)
- ../../pentesting-web/deserialization/exploiting-__viewstate-parameter.md (ViewState/machineKey abuse)
- CVE-2019-18935 (Telerik RAU deserialization)
- CVE-2025-34509 (Sitecore chain)
