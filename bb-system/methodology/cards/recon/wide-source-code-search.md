# Wide Source Code Search

`generic-methodologies-and-resources/external-recon-methodology/wide-source-code-search.md` · **recon** · [raw HackTricks page](../../../knowledge/raw/generic-methodologies-and-resources/external-recon-methodology/wide-source-code-search.md)

> Catalog of indexed code-search platforms (regex/symbol/path-scoped across millions of repos) and a methodology to pivot from an org name into high-signal files -- CI/CD, IaC, devcontainers, internal hosts -- not just generic credential strings.

## Fire when you see (fingerprints)
- You have a company/org name and want to pivot into its repos, branches, and high-signal files
- Hunting attack surface in CI/CD, Terraform/Helm/K8s, devcontainers, SSO/OIDC/SAML configs, internal URLs
- Need regex/symbol/diff/history search that generic GitHub search can't do
- Need to recover deleted strings or inspect non-default branches/tags without cloning everything


## Detection
- 1. Start with indexed platforms (GitHub Code Search, GitLab Exact/Advanced, Sourcegraph, Sourcebot, SearchCode, Grep.app) to identify repos/owners/paths/code families
- 2. Pivot into high-signal locations rather than generic password/secret strings
- 3. Search for attack surface: CI/CD workflows, devcontainer bootstrap, Terraform/Helm/K8s manifests, SSO/OIDC/SAML, internal/staging/admin URLs, dangerous code paths (exec, template render, SSRF fetchers, deserializers, ZIP extract, YAML load)
- 4. Clone and search locally when you need non-default branches, full history, PCRE2/multiline, or bulk automation
- 5. Escalate to dedicated secret scanners (TruffleHog/Gitleaks) for secrets triage/verification
- Use regex/path/language/symbol/boolean filters and revision/diff search to reduce noise and reach deleted or branch-specific code


## Exploitation
- Target privileged GitHub Actions triggers: pull_request_target, workflow_run, workflow_call, secrets: inherit, id-token: write, runs-on: self-hosted, and uses: lines pinned to tags not full commit SHAs
- Devcontainer config mining: remoteEnv, containerEnv, initializeCommand, postCreateCommand, mounts, referenced Dockerfiles/scripts; devcontainer-feature.json + install.sh entrypoint
- Other control-plane files: .gitlab-ci.yml, azure-pipelines.yml, cloudbuild.yaml, Jenkinsfile, buildkite*, atlantis.yaml, terragrunt.hcl, helmfile.yaml, skaffold.yaml, argocd*
- Local mass clone + ripgrep PCRE2 for token formats across org repos
- Explicit history/branch/diff search via git for-each-ref + git grep over all refs, and git log --all -p -G regex to recover deleted secrets
- Sourcegraph type:diff / type:commit as no-clone pivot for deleted/branch-specific strings


## Payloads
```
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "ACTIONS_STEP_DEBUG")
org:target (path:terraform OR path:helm OR language:HCL OR language:YAML) ("role_arn" OR "assume_role" OR "client_secret" OR "access_key")
org:target ("BEGIN PRIVATE KEY" OR "ghp_" OR "github_pat_" OR "AIza" OR "xoxb-")
org:target (path:.env OR path:values.yaml OR path:application-prod OR path:credentials)
org:target path:.github/workflows ("workflow_call" OR "secrets: inherit" OR "id-token: write" OR "self-hosted")
org:target path:.github/workflows ("uses:" AND NOT /@[0-9a-f]{40}/)
org:target (path:.devcontainer OR path:devcontainer.json) ("remoteEnv" OR "containerEnv" OR "initializeCommand" OR "postCreateCommand" OR "mounts")
org:target ("devcontainer-feature.json" OR "install.sh") ("curl " OR "wget " OR "docker.sock" OR "sudo ")
org:target ("internal" OR "corp" OR "staging") ("https://" OR "ssh://") NOT path:test
gh repo list TARGET_ORG --limit 1000 --json nameWithOwner,sshUrl | jq -r '.[].sshUrl' | while read -r repo; do dst="repos/$(basename "$repo" .git)"; git clone --depth 1 "$repo" "$dst" 2>/dev/null || true; done
rg -n --pcre2 -g '!{.git,node_modules,vendor,dist,build,coverage}' '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|AIza[0-9A-Za-z\-_]{35}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)' repos/
git -C "$REPO_DIR" fetch --all --tags --prune
git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags | while read -r ref; do git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true; done
git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```


## Tools
- Sourcebot
- Sourcegraph
- GitHub Code Search
- GitLab Exact Code Search (Zoekt)
- GitLab Advanced Search
- SearchCode
- Grep.app
- gh CLI
- ripgrep (rg --pcre2)
- git (for-each-ref / grep / log -p -G)
- TruffleHog
- Gitleaks


## Notes
- Blind spot: default-branch-only indexing is common across GitHub/GitLab/Sourcebot -> clone for branches/tags/history
- GitLab Exact Code Search only indexes files <1MB with <20,000 trigrams; Advanced Search covers comments/commits/wikis
- Devcontainer configs can be branch-specific and live in multiple .devcontainer/<variant>/ paths -- clean default branch != clean everywhere
- Reusable workflows/actions and devcontainer features may live outside the obvious file (.github/actions/, action.yml, devcontainer-feature.json, install.sh)
- Search syntax differs per platform -- adapt dorks between GitHub/GitLab/Sourcegraph/Sourcebot
- Useful capabilities to prioritize: regex, path filters, language filters, symbol-aware search, boolean NOT to cut test/generated/vendored, revision/diff search


## Related
- generic-methodologies-and-resources/external-recon-methodology/github-leaked-secrets.md
