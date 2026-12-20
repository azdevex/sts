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
| `pages: read` / `write` | Pages: read / read & write | read or change GitHub Pages settings and builds |
| `secrets: read` / `write` | Secrets: read / read & write | **`write` lets the workflow create, overwrite and delete the repo's Actions secrets** |
| `administration: write` | Administration: read & write | **dangerous as a token: it can delete repositories and change their settings, visibility and collaborators.** Only through an explicit rule, never a broad one |
| `repositories: create` | Administration: read & write, installed on **all** repositories | broker-side only: the broker creates the repo, no token returned |
| (Metadata: read) | Metadata: read | always granted by GitHub; the broker uses it for the default-branch check |
| `releases: publish` | Contents: read & write | broker-side only, no token returned |

A rule may only name `contents`, `workflows`, `actions`, `packages`, `pages`, `secrets` and `administration` (read or write; `metadata` is read only). The broker reads each installation's *actual* granted permissions at request time and refuses a request, naming the missing permission, when the rule asks for more than that installation has. So the owner can add permissions to the app later (and accept the change on each installation) without redeploying the broker. Unknown keys invalidate a rule (fail closed). Rules asking for a permission outside that list are invalid.

**Keep sensitive grants narrow.** `secrets: write` lets a workflow create or overwrite the target repo's secrets, and `workflows: write` lets it change workflow files (and so run arbitrary code with the repo's secrets). `contents: write` can push code. Give them only through rules with an exact `subject` and `job_workflow_ref`, and a single named target, never `targets: '*'` with a broad pattern.

**Creating repositories.** GitHub can create a repository only with a token that is not narrowed to a list of repos, and only with Administration write, which also deletes repositories and changes their settings. So the broker does not hand that out by default: a rule with `repositories: create` lets the broker create the repository itself. Such a rule is read only from the owner's `.github` repo (never from a single repo), and has no target:

```yaml
# owner/.github/.github/sts/create.yaml
users: [{login: octocat, id: 583231}]    # or subject / subject_pattern for workflows
repositories: create
repo_name_pattern: 'sts-.*'               # optional, whole-name regex; ours: any name
visibility: private                       # private (default), public or any
```

`POST /repos` `{ "owner": "org", "rule": "create", "name": "sts-new", "visibility": "private", "description": "..." }` returns `{ full_name, html_url, private }`. It works only if the app's installation on that organization has Administration write and covers **all repositories** (a selected-repositories installation is refused with a reason). The rule's visibility is the cap: a request for another visibility is refused. A plain `administration` token grant is possible but must be written out explicitly and should be as narrow as any other dangerous grant.

**Isolation (deny by default).** The target's owner decides: rules are read only from the target's own repo and from `<target owner>/.github`, so a rule in `azdevex/.github` can never give access to another organization's repo, and `targets` may only list plain repo names of that owner (`owner/repo` is an invalid rule). A rule in a repo's `.github/sts/` covers only that repo. Without a rule, with an invalid rule, or when the claims do not match, the answer is a refusal. A caller from another owner is accepted only when the target owner's rule names it (a `subject`/`subject_pattern` that matches it); `${owner}` in a pattern expands to the *target's* owner. The token is always limited to the one target repo and to the permissions the installation really holds.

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

## Using the broker from your machine

Callers outside a workflow send a **GitHub user token** instead of an OIDC token, for example `gh auth token` or a token from the app's device flow. The broker calls `GET /user`, takes the login and numeric id, and forgets the token: it is never stored or logged, never sent anywhere else, and its scopes are ignored. A rule must name the user, with both login and numeric id, so a renamed or reused login does not match:

```yaml
# owner/.github/.github/sts/local-publish.yaml
targets: sts-check-public
users:
  - login: octocat
    id: 583231          # curl -s https://api.github.com/users/octocat | jq .id
permissions:
  contents: write       # same grants and limits as for workflows
releases: publish
```

`users` can stand alone, or sit beside `subject`/`subject_pattern` (then either kind of caller may match). A rule without `users` refuses users; a rule with only `users` refuses workflows. `default_branch` applies to workflow callers only. Deny by default: a user is allowed only by a rule in the target owner's repos that names them.

```sh
BROKER=https://sts.ref12cf.workers.dev
GH=$(gh auth token)

# a scoped one-hour token
curl -s -H "Authorization: Bearer $GH" -d '{"target":"azdevex/sts-check-public","rule":"local-publish"}' $BROKER/token

# or let the broker publish a release, with an asset
curl -s -H "Authorization: Bearer $GH" -d "{\"target\":\"azdevex/sts-check-public\",\"rule\":\"local-publish\",\"tag\":\"v0.1.0\",\"commit\":\"$(git rev-parse HEAD)\",\"assets\":[{\"name\":\"a.txt\",\"content_base64\":\"$(base64 -w0 a.txt)\"}]}" $BROKER/release
```

The `commit` must be a full sha that exists in the target repo. The device flow only works if "Enable Device Flow" is switched on in the GitHub App's settings (the owner's setting; the broker does not change it).

## API

The bearer token is the workflow's OIDC token with audience = the broker URL, or a GitHub user token (see above). Refusals are `403` with `{"error":"denied","reason":"..."}` and never contain a token.

* `POST /token` `{ "target": "owner/repo", "rule": "name", "permissions": { "contents": "write" } }` (permissions optional, a subset of the rule's) returns `{ token, expires_at, permissions, repository }`.
* `POST /repos` creates a repository (see above).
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

