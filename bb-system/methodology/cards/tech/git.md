# Exposed .git & Server-side Git Integration Abuse

`network-services-pentesting/pentesting-web/git.md` · **tech** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/git.md)

> An exposed .git directory lets you reconstruct source and hunt secrets, and any server-side git integration that runs native git on attacker-influenced repos/paths can be driven to config/hook command execution, filesystem escape via symlinks, or argument injection.

## Fire when you see (fingerprints)
- Accessible /.git/ (config, HEAD, index, packed-refs, objects/, refs/) over HTTP
- Directory listing of .git or fetchable .git/index even when listing disabled
- App that clones attacker-controlled repos and runs git status/diff/checkout/pull/merge/commit or dependency sync
- Backend regenerates .git/config from user-controlled repo/dependency names, refs, workspace ids
- Gogs <= 0.13.3 contents API (CVE-2025-8110)
- node_modules/pkg/.git/config style indirect paths; file: / ./ local npm deps


## Detection
- wget -r http://web.com/.git then git diff; or git-dumper for parallel fetch
- GitDump brute-forces object names from .git/index/packed-refs when traversal disabled
- Post-dump triage: git checkout -- . ; git log --graph --oneline --decorate --all ; git config -l ; ls .git/hooks
- Secret scanning: trufflehog git file://$PWD --only-verified --json ; gitleaks git . --report-format json
- git-vuln-finder scans commit messages for CVEs


## Exploitation
- Dump .git -> reconstruct working tree -> inspect config for creds/remote URLs/internal paths
- Write/append .git/config directives for RCE on later git actions: core.fsmonitor (status/diff), core.sshCommand/core.gitProxy (fetch/push/clone), credential.helper, filter.<n>.clean/smudge (add/checkout/clone), diff.external (diff), core.hooksPath
- Append-only still works: duplicate [core] section, last value wins
- Direct hook write: plant .git/hooks/post-checkout, post-merge, pre-commit
- hooksPath path traversal: inject ../../.. when repo/dependency name copied into hooksPath; overwrite another workspace's .git/config via ref/dest-path traversal
- Buried bare repo: nest bare repo, set bare=false, add core.worktree + core.fsmonitor; service cd's in and runs git -> executes helper
- Git argument injection: untrusted branch/ref/path starting with - parsed as option (e.g. --pathspec-from-file=<file> with git rm); unescaped working dir in cd #{dir} && git -> $(id)
- Symlink escape: repo link -> ../../../etc/ then repo/link/passwd resolves to /etc/passwd (read/write escape)


## Escalation
- File read -> creds in .git/config -> remote access
- File write/append -> config/hook directive -> server-side command execution
- Path traversal -> hooksPath redirect -> RCE; race the config rewrite to win
- Symlink write (Gogs CVE-2025-8110) -> write root authorized_keys or overwrite .git/config core.sshCommand -> RCE on next git network op


## Bypasses
- GitDump recovers repo even when directory traversal/listing disabled
- Append-only config writes exploit duplicate-INI last-value-wins
- Blacklist bypass: reach .git/config via node_modules/pkg/.git/config symlink resolution
- JGit/libgit2/go-git ignore hook/config RCE directives — hunt for fallback to native git CLI; JGit core.symlinks=true still materializes attacker symlinks
- Gogs write happens before commit fails — generic failure response does not mean write failed


## Payloads
```
python3 git-dumper.py https://victim/.git/ out && cd out && git checkout -- .
git update-index --chmod=+x pre-commit (ship mode 100755 hook)
ln -s /root/.ssh root_ssh; git add/commit/push; PUT /api/v1/repos/<u>/<r>/contents/root_ssh/authorized_keys (Gogs CVE-2025-8110)
repo/link -> ../../../etc/ then access repo/link/passwd
```


## Tools
- git-dumper (arthaud; holly-hacker parallel rewrite)
- GitTools, Git-Money, DVCS-Pillage, Ebryx/GitDump
- GitKraken (inspect)
- TruffleHog v3+, Gitleaks, Gitrob, repo-security-scanner, git-vuln-finder


## Notes
- Native git CLI is the primitive; JGit/libgit2/go-git usually don't run the same hooks/config helpers but may still be hit via path/symlink handling
- Deleting/corrupting .git/HEAD may make git fall through to a planted bare repo
- Upgrade Gogs to 0.13.4+, run non-root, disable open registration, alert on unexpected repo creation / PutContents


## Related
- file-inclusion/README.md (path traversal)
- race-condition.md
- linux-hardening/interesting-files-permissions/write-to-root.md
