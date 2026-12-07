# Custom UDP RPC Enumeration & File-Transfer Abuse (game engines)

`network-services-pentesting/pentesting-web/custom-protocols.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/custom-protocols.md)

> Home-grown UDP RPC stacks in multiplayer games can be mapped with Frida via the engine's own reflection helpers, then file-transfer RPCs abused for path-traversal arbitrary file write that escalates to live asset-swap RCE.

## Fire when you see (fingerprints)
- Older multiplayer game titles with custom RPC-over-UDP (e.g. Anno 1404: Venice, NetComEngine3.dll with RMC_CallMessage dispatcher)
- Datagrams parsing fields: ID (16-bit verb), Flags, Source, TargetObject, Method
- Engine exports reflection helpers like ClassToMethodName() / TargetName()
- RPC verbs named SendFile/Upload/ShareSave/OnSendFileInit/OnSendFileData
- World-writable game install directory; DEFLATE-based RDA archives (XOR-obfuscated metadata via srand(0xA2C2A)); Granny 3D .gr2 assets, granny2.dll


## Detection
- Attach Frida to the game process and brute-force object IDs (24-bit) and method IDs (16-bit), calling the engine's name-resolution helpers to enumerate the reachable RPC surface without captures/symbols
- Dump Flags to identify reliability features (ACK/resend) before fuzzing — custom UDP stacks silently drop malformed packets
- Store the enumerated map as a fuzzing corpus; flag objects that touch filesystem/world-state/scripting
- Check target-dir ACLs via icacls to confirm an unprivileged user can drop code there


## Exploitation
- Frida surface enumerator loops over obj IDs (0..0x9000000 step 0x400000) x method IDs (0..0x40), logging TargetName + ClassToMethodName
- File-transfer handshake: OnSendFileInit carries UTF-16 filename, OnSendFileData streams raw chunks
- Frida hook on ByteStreamWriteString() swaps the filename pointer to a traversal payload while keeping packet sizes intact
- Victim clients do zero sanitisation and write to attacker-supplied path -> arbitrary file write


## Escalation
- Drop DLLs for search-order hijacking on next launch
- Overwrite RDA asset archives so weaponized models/textures/scripts load live in the same session
- Trojanized .gr2 overwrites SectionContentArray via two-stage relocation -> arbitrary 4-byte write in granny2.dll; with ASLR disabled + DEP off, hijack malloc/free pointers -> immediate RCE


## Payloads
```
evil = Memory.allocUtf16String('..\\..\\..\\..\\Sauvegarde.sww')  // traversal filename swap
Interceptor.attach(writeStr, { onEnter(args){ if(src.readUtf16String().indexOf('Sauvegarde.sww')!==-1) args[1].writePointer(evil) } })
```


## Tools
- Frida (frida -l explore-surface.js Addon.exe)
- RDAExplorer (unpack/repack RDA archives)
- icacls (ACL check)


## Notes
- Generalizes to any binary protocol exposing internal reflection helpers: intercept dispatcher, brute-force IDs, log what the engine already knows
- Even length-checked filenames often skip canonicalizing ..\ or mixed / vs \ — brute-force all separators
- Pattern: combine RPC-level traversal for delivery + unsafe relocation processing for code execution

