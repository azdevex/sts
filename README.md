# sts

A GitHub OIDC token broker, run as a Cloudflare Worker. A workflow in one repo proves who it is with its GitHub OIDC token and gets either

* a **one-repo, one-hour GitHub App installation token** limited to the permissions a rule grants, or
* a **release published by the broker itself** (`releases: publish`), so no write token ever leaves the broker.

No repository holds a secret and no personal token is involved. The only secret is the GitHub App's private key, held by the Worker (Durable Object storage, encrypted with the Worker secret `KEY_SECRET`). The app is created through GitHub's manifest flow at `/setup`, so nobody sees the key. Setup closes for good once the app exists. Tokens and keys are never logged.

## Rules

Rules live at `.github/sts/<name>.yaml`, in octo-sts format. For a target `owner/repo` the broker reads the rule from the target repo first, then from `owner/.github` (using an installation token of the owner, so the app must be installed on those repos).

```yaml
# owner/.github/.github/sts/publish-token.yaml
targets: sts-check-public          # extension: '*', one repo name, or a list (required in .github)
issuer: https://token.actions.githubusercontent.com   # default
subject: repo:azdevex/sts-check-private:ref:refs/heads/main
# or subject_pattern: regex; claim_pattern: { claim: regex } (all must match)
claim_pattern:
  job_workflow_ref: 'azdevex/sts-check-private/\.github/workflows/release\.yml@refs/heads/main'
permissions:                        # token permissions, at most what the app has
  contents: write
```

Octo-sts fields: `issuer`, `subject`, `subject_pattern`, `claim_pattern`, `permissions`. Patterns are regexes that must match the whole value. **Extensions**:

* `targets` - which repos of the owner the rule covers: `'*'`, a name or a list. Required in a rule in `owner/.github`; not allowed in a rule inside a single repo, which covers only that repo.
* `${owner}` in a pattern is replaced by the target's owner (regex-escaped), so one file can match any caller repo of that owner.
* `releases: publish` - the caller may have the broker create releases (and upload assets) in the target. It never yields a token.
* `default_branch: true` - the run's `ref` must be the default branch of the caller repository. The broker looks it up, so the app must be installed on the caller repo; otherwise the request is refused.

Rule permissions and the app permission each one needs (GitHub App settings, "Repository permissions"):

| rule permission | app permission needed | used for |
|---|---|---|
| `contents: read` / `write` | Contents: read / read & write | read code; push code, create releases |
| `workflows: write` | Workflows: read & write | push changes to `.github/workflows/*` (needs `contents: write` too for the push) |
| `actions: read` / `write` | Actions: read / read & write | read runs and artifacts; run, cancel, re-run workflows |
| `packages: read` / `write` | Packages: read / read & write | container registry and other packages (ghcr.io support for installation tokens is limited by GitHub) |
| (Metadata: read) | Metadata: read | always granted by GitHub; the broker uses it for the default-branch check |
| `releases: publish` | Contents: read & write | broker-side only, no token returned |

A rule may only name `contents`, `workflows`, `actions` and `packages` (read or write; `metadata` is read only). The broker reads each installation's *actual* granted permissions at request time and refuses a request, naming the missing permission, when the rule asks for more than that installation has. So the owner can add permissions to the app later (and accept the change on each installation) without redeploying the broker. Unknown keys invalidate a rule (fail closed). Rules asking for a permission outside that list are invalid.

Other details: A rule with only `releases` refuses token requests.

Orgs with immutable subjects get `repo:owner@<id>/name@<id>:ref:...`; the optional `(@[0-9]+)?` groups accept both forms.

Example, any repo of `azdevex` may publish releases to any repo of `azdevex` from its default branch:

```yaml
targets: '*'
subject_pattern: 'repo:${owner}(@[0-9]+)?/[^:@]+(@[0-9]+)?:ref:refs/heads/.*'
claim_pattern:
  repository_owner: '${owner}'
default_branch: true
releases: publish
```

## API

The bearer token is the workflow's OIDC token with audience = the broker URL. Refusals are `403` with `{"error":"denied","reason":"..."}` and never contain a token.

* `POST /token` `{ "target": "owner/repo", "rule": "name", "permissions": { "contents": "write" } }` (permissions optional, a subset of the rule's) returns `{ token, expires_at, permissions, repository }`.
* `POST /release` `{ "target", "rule", "tag", "commit": "<40-char sha>", "name", "notes", "draft", "prerelease", "assets": [{ "name", "content_base64", "content_type" }] }` returns `{ id, html_url, tag, assets }`. The release is created as a draft, assets are uploaded, then it is published, so it never appears without its assets.

## Workflow snippet

```yaml
permissions:
  id-token: write
steps:
  - name: Get a token
    run: |
      BROKER=https://sts.ref12cf.workers.dev
      OIDC=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$BROKER" | jq -r .value)
      TOKEN=$(curl -sf -H "Authorization: Bearer $OIDC" -d '{"target":"azdevex/sts-check-public","rule":"publish-token"}' $BROKER/token | jq -r .token)
      echo "::add-mask::$TOKEN"; echo "GH_TOKEN=$TOKEN" >> "$GITHUB_ENV"
```

## Develop

`npm ci && npm test` (Node 24). Deploy: set the Worker secret `KEY_SECRET` (any long random string), `npx wrangler deploy`, open `/setup`.

