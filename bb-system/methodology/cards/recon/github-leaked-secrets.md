# GitHub Dorks & Leaked Secrets

`generic-methodologies-and-resources/external-recon-methodology/github-leaked-secrets.md` · **recon** · [raw HackTricks page](../../../knowledge/raw/generic-methodologies-and-resources/external-recon-methodology/github-leaked-secrets.md)

> Hunt credentials/API keys leaked in an org's and its developers' GitHub (code, history, PR refs, gists, issues, Actions logs) using scanners plus a large catalog of code-search dorks and modern token prefixes.

## Fire when you see (fingerprints)
- Target company has a GitHub org or identifiable developers with public repos
- You have an org name and want org-wide secret scanning
- Need to recover secrets from non-default branches, git history, deleted commits, PR refs, or gist revisions
- Looking for a cheap/easy win via leaked AWS/Slack/GitHub/cloud tokens
- Found a repo and want to scan its full history + archives for credentials


## Detection
- Identify the org and its developers' accounts (org repos + personal repos of employees)
- Run live-verifying scanners org-wide: TruffleHog v3 (github source, verified only, including wikis/issues/PR/gist comments)
- Clone-and-scan each repo with Gitleaks for full history (GitHub code search indexes default branch only)
- Fetch PR refs (refs/pull/<n>/head) and gist git history before scanning -- these hold commits unreachable via git log --all and survive fork deletion / history rewrites
- Run the dork catalog in the GitHub Code Search UI (UI supports regex; REST/gh search code uses legacy engine, no regex)
- Scope-match: use org:Target qualifier dorks for targeted hits; grep for modern token prefixes
- Escalate to Wide Source Code Search for broader cross-platform coverage


## Exploitation
- TruffleHog v3 verifies many credentials live and covers org repos, issues/PRs, gists, wikis
- Gitleaks scans repos, dirs, and archives (--max-archive-depth); parses git log -p --all to catch removed secrets
- PR-ref fetch exposes unmerged commits even after contributor deletes the fork; rewriting branch history leaves secrets reachable via PR refs
- Gist git history: current files can miss a credential removed in a later revision -> clone the gist repo and scan all revisions
- Actions workflow logs/artifacts: read access lets you view/download them, secret redaction not guaranteed
- Modern token prefixes to grep: ghp_/gho_/ghu_/ghs_/ghr_/github_pat_, Slack xoxb-/xoxp-/xoxa-/xoxs-/xoxc-/xoxe-, AWS/GOOGLE_API_KEY/AZURE/OPENAI/ANTHROPIC keys
- org:Target scoped dorks for AWS keys, bucket names, S3 endpoints


## Payloads
```
trufflehog github --org Target --results=verified --include-wikis --issue-comments --pr-comments --gist-comments
export GITHUB_TOKEN=<token>
gitleaks git -v --log-opts="--all" <repo>
gitleaks dir -v <path>
gitleaks dir with --max-archive-depth 1
gh repo list Target --limit 1000 --json nameWithOwner,url | jq -r '.[].url' | while read -r r; do tmp=$(mktemp -d); git clone --depth 1 "$r" "$tmp" && gitleaks dir -v "$tmp" || true; rm -rf "$tmp"; done
noseyparker scan --datastore np.db org/ && noseyparker report --datastore np.db
ggshield secret scan path -r .
ggshield secret scan repo <path-or-url>
git fetch origin 'refs/pull/123/head:refs/remotes/origin/pr/123'
git fetch origin '+refs/pull/*/head:refs/remotes/origin/pr/*'
git clone https://gist.github.com/GIST_ID.git ; gitleaks git -v --log-opts="--all" GIST_ID
org:Target "AWS_ACCESS_KEY_ID"
org:Target "aws_secret_key"
org:Target "S3_SECRET_ACCESS_KEY"
org:Target "S3_ENDPOINT"
org:Target "bucket_name"
filename:.env DB_USERNAME NOT homestead
filename:.env MAIL_HOST=smtp.gmail.com
filename:.git-credentials
filename:.npmrc _auth
filename:id_rsa or filename:id_dsa
filename:wp-config.php
filename:config.php dbpasswd
filename:settings.py SECRET_KEY
filename:credentials aws_access_key_id
filename:master.key path:config
filename:prod.secret.exs
extension:pem private
extension:json googleusercontent client_secret
extension:sql mysql dump password
HEROKU_API_KEY language:shell
shodan_api_key language:python
jsforce extension:js conn.login
"site.com" FIREBASE_API_JSON=
SECRET_KEY_BASE=
WORDPRESS_DB_PASSWORD=
```


## Tools
- TruffleHog (v3)
- Gitleaks
- Nosey Parker (archived)
- Titus
- ggshield (GitGuardian)
- RExpository
- detect-secrets
- gitGraber
- shhgit
- github-dorks
- gitrob
- git-all-secrets
- git-secrets
- gittyleaks
- GitDorker
- gh CLI (gh repo list / gh search code)
- git fetch / git log -p --all
- GitHub Code Search UI
- betterleaks
- Leakos


## Notes
- GitHub Code Search indexes default branch only and skips oversized files -> clone + local scan for thoroughness
- Regex only works in the Code Search UI, not REST / gh search code (legacy engine)
- Scan BOTH org repos and employees' personal repos
- Valid leaked credential/token = easy win; verify (TruffleHog --results=verified) before relying on it
- PR refs and gist revisions are the commonly-missed hiding spots -- fetch them explicitly before scanning


## Related
- generic-methodologies-and-resources/external-recon-methodology/wide-source-code-search.md
- generic-methodologies-and-resources/external-recon-methodology/README.md
