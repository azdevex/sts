import { test } from "node:test";
import assert from "node:assert/strict";
import { handle, type Store } from "../src/app.ts";
import { parseRule, RuleError } from "../src/rules.ts";
import { encryptText } from "../src/keys.ts";
import { AUD, NARROW_RULE, NOW, ORG_RULE, appPem, claimsFor, fakeGithub, signOidc } from "./helpers.ts";

const env = { KEY_SECRET: "test-secret", AUDIENCE: AUD };
const memStore = (): Store & { m: Map<string, any> } => {
  const m = new Map<string, any>();
  return { m, get: async (k) => m.get(k) ?? null, put: async (k, v) => { m.set(k, structuredClone(v)); }, take: async (k) => { const v = m.get(k) ?? null; m.delete(k); return v; } };
};
async function world(extra: Record<string, string> = {}, installed = ["sts-check-public", ".github", "sts-check-private", "repo"], held?: Record<string, string>, orgs?: string[], selection?: string) {
  const store = memStore();
  store.m.set("app", { id: 42, slug: "azdevex-sts", key: await encryptText(env.KEY_SECRET, appPem.privateKey) });
  const files = { "azdevex/.github:.github/sts/release-any.yaml": ORG_RULE, "azdevex/.github:.github/sts/publish-token.yaml": NARROW_RULE, ...extra };
  const gh = fakeGithub({ files, installed, held, orgs, selection });
  const d = { fetch: gh.fetch, store, now: () => NOW };
  const call = async (path: string, claims: any, body: any, token?: string) => {
    const t = token ?? (await signOidc(claims));
    const res = await handle(new Request(AUD + path, { method: "POST", headers: { authorization: "Bearer " + t }, body: JSON.stringify(body) }), env, d);
    return { status: res.status, text: await res.text() };
  };
  return { store, gh, d, call };
}
const PRIV = "azdevex/sts-check-private", PUB = "azdevex/sts-check-public";
const SHA = "a".repeat(40);

test("narrow rule hands out a token limited to the target repo and rule permissions", async () => {
  const w = await world();
  const r = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "publish-token" });
  assert.equal(r.status, 200);
  const j = JSON.parse(r.text);
  assert.equal(j.repository, PUB);
  assert.deepEqual(j.permissions, { contents: "write" });
  const req = w.gh.calls.filter((c) => c.url.endsWith("/access_tokens")).at(-1)!;
  assert.deepEqual(req.body, { repositories: ["sts-check-public"], permissions: { contents: "write" } });
});

test("permission the narrow rule does not give is refused", async () => {
  const w = await world();
  for (const perms of [{ issues: "write" }, { contents: "write", actions: "read" }]) {
    const r = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "publish-token", permissions: perms });
    assert.equal(r.status, 403); assert.match(r.text, /does not grant permission/); assert.doesNotMatch(r.text, /ghs_/);
  }
});

test("token request under the org-wide rule is refused (releases only)", async () => {
  const w = await world();
  const r = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "release-any" });
  assert.equal(r.status, 403); assert.match(r.text, /grants no token permissions/); assert.doesNotMatch(r.text, /ghs_/);
});

test("workflow on another branch is refused (narrow: subject; org: default branch)", async () => {
  const w = await world();
  const c = claimsFor(PRIV, "refs/heads/feature");
  const a = await w.call("/token", c, { target: PUB, rule: "publish-token" });
  assert.equal(a.status, 403); assert.match(a.text, /subject does not match/);
  const b = await w.call("/release", c, { target: PUB, rule: "release-any", tag: "v1", commit: SHA });
  assert.equal(b.status, 403); assert.match(b.text, /default branch \(main\)/);
});

test("immutable (id-qualified) subjects are accepted by the org-wide rule", async () => {
  const w = await world();
  const r = await w.call("/release", claimsFor(PRIV, "refs/heads/main", { sub: "repo:azdevex@371330022/sts-check-private@1504750842:ref:refs/heads/main" }), { target: PUB, rule: "release-any", tag: "v1", commit: SHA });
  assert.equal(r.status, 200, r.text);
});

test("caller from another owner is refused", async () => {
  const w = await world();
  const r = await w.call("/release", claimsFor("evil/sts-check-private"), { target: PUB, rule: "release-any", tag: "v1", commit: SHA });
  assert.equal(r.status, 403); assert.match(r.text, /subject does not match/);
  const r2 = await w.call("/release", claimsFor("evil/x", "refs/heads/main", { sub: "repo:azdevex/x:ref:refs/heads/main" }), { target: PUB, rule: "release-any", tag: "v1", commit: SHA });
  assert.equal(r2.status, 403); assert.match(r2.text, /repository_owner/);
});

test("org-wide rule publishes a release through the broker; no token in the response", async () => {
  const w = await world();
  const r = await w.call("/release", claimsFor(PRIV), { target: PUB, rule: "release-any", tag: "v1", commit: SHA, name: "One", notes: "n", assets: [{ name: "a.txt", content_base64: Buffer.from("hi").toString("base64") }] });
  assert.equal(r.status, 200, r.text);
  assert.doesNotMatch(r.text, /ghs_/);
  const j = JSON.parse(r.text);
  assert.equal(j.draft, false); assert.equal(j.assets[0].name, "a.txt");
  const create = w.gh.calls.find((c) => c.method === "POST" && c.url.endsWith("/releases"))!;
  assert.equal(create.body.target_commitish, SHA);
  assert.equal(create.body.draft, true);
  assert.ok(w.gh.calls.some((c) => c.method === "PATCH"));
});

test("a rule without releases: publish cannot publish", async () => {
  const w = await world();
  const r = await w.call("/release", claimsFor(PRIV), { target: PUB, rule: "publish-token", tag: "v1", commit: SHA });
  assert.equal(r.status, 403); assert.match(r.text, /releases: publish/);
});

test("narrow rule does not apply to other targets; missing rule; bad token", async () => {
  const w = await world();
  const a = await w.call("/token", claimsFor(PRIV), { target: "azdevex/other", rule: "publish-token" });
  assert.equal(a.status, 403);
  const b = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "nope" });
  assert.equal(b.status, 404);
  const c = await w.call("/token", { ...claimsFor(PRIV), aud: "https://other" }, { target: PUB, rule: "publish-token" });
  assert.equal(c.status, 401);
  const d = await w.call("/token", null, { target: PUB, rule: "publish-token" }, "garbage");
  assert.equal(d.status, 401);
});

test("repo-level rule in the target repo is found first and covers only that repo", async () => {
  const own = `subject: repo:azdevex/sts-check-private:ref:refs/heads/main\npermissions:\n  contents: read\n`;
  const w = await world({ "azdevex/sts-check-public:.github/sts/publish-token.yaml": own });
  const r = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "publish-token" });
  assert.deepEqual(JSON.parse(r.text).permissions, { contents: "read" });
});

test("rule asks for a permission the installation lacks: refused with a reason; later grant works", async () => {
  const wf = `targets: sts-check-public\nsubject: repo:azdevex/sts-check-private:ref:refs/heads/main\npermissions:\n  workflows: write\n  actions: read\n`;
  let w = await world({ "azdevex/.github:.github/sts/wf.yaml": wf });
  let r = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "wf" });
  assert.equal(r.status, 403); assert.match(r.text, /does not have permission workflows: write/); assert.doesNotMatch(r.text, /ghs_/);
  w = await world({ "azdevex/.github:.github/sts/wf.yaml": wf }, undefined, { contents: "write", metadata: "read", workflows: "write", actions: "read" });
  r = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "wf" });
  assert.equal(r.status, 200); assert.deepEqual(JSON.parse(r.text).permissions, { workflows: "write", actions: "read" });
  w = await world({ "azdevex/.github:.github/sts/wf.yaml": wf.replace("actions: read", "actions: write") }, undefined, { contents: "write", metadata: "read", workflows: "write", actions: "read" });
  r = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "wf" });
  assert.equal(r.status, 403); assert.match(r.text, /actions: write \(it has actions: read\)/);
});

test("isolation: an azdevex rule never gives access to another organization's repo", async () => {
  // the app is installed in "other" too, which has no rules at all
  const w = await world({}, undefined, undefined, ["azdevex", "other"]);
  for (const [path, rule, extra] of [["/token", "publish-token", {}], ["/release", "release-any", { tag: "v1", commit: SHA }]] as const) {
    const r = await w.call(path, claimsFor(PRIV), { target: "other/repo", rule, ...extra });
    assert.equal(r.status, 404, r.text); assert.match(r.text, /no rule named/); assert.doesNotMatch(r.text, /ghs_/);
  }
  // the foreign target's rules were looked up in the foreign owner only, never in azdevex's .github
  assert.ok(!w.gh.calls.some((c) => c.url.includes("/repos/azdevex/.github/contents") && /other/.test(c.url)));
});

test("isolation: a rule cannot name a repo of another owner; unnamed foreign callers are refused", async () => {
  assert.throws(() => parseRule("subject: a\ntargets: other/repo\n", true), RuleError);
  assert.throws(() => parseRule("subject: a\ntargets: ['x', 'other/repo']\n", true), RuleError);
  assert.throws(() => parseRule("subject: a\ntargets: 'sts-.*'\n", true), RuleError);
  const w = await world();
  // a foreign caller only gets through if the target owner's rule names it explicitly; the org rule matches the owner only
  const r = await w.call("/release", claimsFor("other/x"), { target: PUB, rule: "release-any", tag: "v1", commit: SHA });
  assert.equal(r.status, 403);
  const t = await w.call("/token", claimsFor("other/x"), { target: PUB, rule: "publish-token" });
  assert.equal(t.status, 403);
});

test("isolation: another owner's own rule cannot reach azdevex repos; a repo's own rule covers only that repo", async () => {
  const w = await world({ "other/.github:.github/sts/grab.yaml": "targets: '*'\nsubject_pattern: '.*'\npermissions:\n  contents: write\n" }, undefined, undefined, ["azdevex", "other"]);
  const r = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "grab" });
  assert.equal(r.status, 404);
  const own = "subject_pattern: '.*'\npermissions:\n  contents: read\n";
  const w2 = await world({ "azdevex/sts-check-public:.github/sts/own.yaml": own });
  const ok = await w2.call("/token", claimsFor(PRIV), { target: PUB, rule: "own" });
  assert.equal(ok.status, 200);
  const other = await w2.call("/token", claimsFor(PRIV), { target: "azdevex/repo", rule: "own" });
  assert.equal(other.status, 404);
  const tokenReq = w2.gh.calls.filter((c) => c.url.endsWith("/access_tokens")).map((c) => c.body.repositories.join());
  assert.ok(tokenReq.every((x) => x === "sts-check-public" || x === ".github" || x === "repo"));
});

const USER_RULE = `targets: sts-check-public\nusers:\n  - login: Octo-Owner\n    id: 857364\npermissions:\n  contents: write\nreleases: publish\n`;
test("user caller: named user gets a scoped token and can publish; others are refused", async () => {
  const w = await world({ "azdevex/.github:.github/sts/user-rule.yaml": USER_RULE });
  const tok = "ghu_octo-owner_857364";
  const t = await w.call("/token", null, { target: PUB, rule: "user-rule" }, tok);
  assert.equal(t.status, 200, t.text);
  assert.deepEqual(JSON.parse(t.text).permissions, { contents: "write" });
  const rel = await w.call("/release", null, { target: PUB, rule: "user-rule", tag: "u1", commit: SHA }, tok);
  assert.equal(rel.status, 200, rel.text); assert.doesNotMatch(rel.text, /ghs_/);
  // renamed/reused login: same login, different id; or same id, different login
  for (const bad of ["ghu_octo-owner_999", "ghu_someone-else_857364", "ghu_other_1"]) {
    const r = await w.call("/token", null, { target: PUB, rule: "user-rule" }, bad);
    assert.equal(r.status, 403); assert.match(r.text, /not named by the rule/);
  }
  // the user token is never forwarded to GitHub except to GET /user
  assert.ok(w.gh.calls.every((c) => !JSON.stringify(c.body ?? "").includes(tok)));
});
test("user caller: rules that do not name users, and workflow-only rules, refuse users; user rules refuse workflows", async () => {
  const w = await world({ "azdevex/.github:.github/sts/user-rule.yaml": USER_RULE });
  for (const rule of ["publish-token", "release-any"]) {
    const r = await w.call("/token", null, { target: PUB, rule }, "ghu_octo-owner_857364");
    assert.equal(r.status, 403); assert.match(r.text, /does not allow GitHub user callers/);
  }
  const r = await w.call("/token", claimsFor(PRIV), { target: PUB, rule: "user-rule" });
  assert.equal(r.status, 403); assert.match(r.text, /does not allow workflow callers/);
  const bad = await w.call("/token", null, { target: PUB, rule: "user-rule" }, "not-a-token");
  assert.equal(bad.status, 401);
});

const CREATE_RULE = `users:\n  - login: octo-owner\n    id: 857364\nrepositories: create\nrepo_name_pattern: 'sts-.*'\n`;
const FULL = { contents: "write", metadata: "read", administration: "write" };
test("repositories: create makes a repo from a user caller; name outside the pattern is refused", async () => {
  const w = await world({ "azdevex/.github:.github/sts/create.yaml": CREATE_RULE }, undefined, FULL);
  const tok = "ghu_octo-owner_857364";
  const ok = await w.call("/repos", null, { owner: "azdevex", rule: "create", name: "sts-create-check" }, tok);
  assert.equal(ok.status, 200, ok.text); assert.doesNotMatch(ok.text, /ghs_/);
  assert.equal(JSON.parse(ok.text).private, true);
  const create = w.gh.calls.find((c) => c.method === "POST" && c.url.endsWith("/orgs/azdevex/repos"))!;
  assert.equal(create.body.name, "sts-create-check"); assert.equal(create.body.private, true);
  const tokReq = w.gh.calls.filter((c) => c.url.endsWith("/access_tokens")).at(-1)!;
  assert.deepEqual(tokReq.body, { permissions: { administration: "write" } });
  const bad = await w.call("/repos", null, { owner: "azdevex", rule: "create", name: "other-name" }, tok);
  assert.equal(bad.status, 403); assert.match(bad.text, /does not match the rule's repo_name_pattern/);
  const pub = await w.call("/repos", null, { owner: "azdevex", rule: "create", name: "sts-x", visibility: "public" }, tok);
  assert.equal(pub.status, 403); assert.match(pub.text, /only allows private/);
  const stranger = await w.call("/repos", null, { owner: "azdevex", rule: "create", name: "sts-y" }, "ghu_someone_1");
  assert.equal(stranger.status, 403); assert.match(stranger.text, /not named by the rule/);
  const dup = await w.call("/repos", null, { owner: "azdevex", rule: "create", name: "exists" }, tok);
  assert.equal(dup.status, 403); // does not match sts-.*
});
test("repositories: create needs the installation to hold Administration write and cover all repositories", async () => {
  const files = { "azdevex/.github:.github/sts/create.yaml": CREATE_RULE };
  let w = await world(files);   // app only has contents/metadata
  let r = await w.call("/repos", null, { owner: "azdevex", rule: "create", name: "sts-a" }, "ghu_octo-owner_857364");
  assert.equal(r.status, 403); assert.match(r.text, /does not have permission administration: write/);
  w = await world(files, undefined, FULL, undefined, "selected");
  r = await w.call("/repos", null, { owner: "azdevex", rule: "create", name: "sts-a" }, "ghu_octo-owner_857364");
  assert.equal(r.status, 403); assert.match(r.text, /needs the installation to cover all repositories/);
});
test("repositories: create is a broker-only grant: no token, no target; rules cannot be used across kinds", async () => {
  const w = await world({ "azdevex/.github:.github/sts/create.yaml": CREATE_RULE }, undefined, FULL);
  const tok = "ghu_octo-owner_857364";
  const a = await w.call("/token", null, { target: PUB, rule: "create" }, tok);
  assert.equal(a.status, 403); assert.doesNotMatch(a.text, /ghs_/);
  const b = await w.call("/release", null, { target: PUB, rule: "create", tag: "v1", commit: SHA }, tok);
  assert.equal(b.status, 403);
  // a rule without repositories: create cannot create; repo-level rules are never read for creation
  const c = await w.call("/repos", null, { owner: "azdevex", rule: "publish-token", name: "sts-z" }, tok);
  assert.equal(c.status, 403);
  const d = await w.call("/repos", null, { owner: "evil", rule: "create", name: "sts-z" }, tok);
  assert.equal(d.status, 404);
});
test("administration as a plain token needs an explicit rule", async () => {
  const w = await world({ "azdevex/.github:.github/sts/admin.yaml": "targets: sts-check-public\nusers: [{login: octo-owner, id: 857364}]\npermissions:\n  administration: write\n" }, undefined, FULL);
  const r = await w.call("/token", null, { target: PUB, rule: "admin" }, "ghu_octo-owner_857364");
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(JSON.parse(r.text).permissions, { administration: "write" });
});

test("default branch cannot be verified when the app does not cover the caller", async () => {
  const w = await world({}, ["sts-check-public", ".github"]);
  const r = await w.call("/release", claimsFor(PRIV), { target: PUB, rule: "release-any", tag: "v1", commit: SHA });
  assert.equal(r.status, 403); assert.match(r.text, /cannot verify the default branch/);
});

test("setup: single-use state, key stored encrypted, setup closes", async () => {
  const store = memStore();
  const gh = fakeGithub({ files: {}, installed: [] });
  const base = gh.fetch;
  const d = { store, now: () => NOW, fetch: (async (u: any, i: any) => String(u).includes("/app-manifests/") ? new Response(JSON.stringify({ id: 42, slug: "azdevex-sts", name: "azdevex-sts", pem: appPem.privateKey })) : base(u, i)) as typeof fetch };
  const page = await (await handle(new Request(AUD + "/setup"), env, d)).text();
  const state = /state=([A-Za-z0-9]+)/.exec(page)![1];
  assert.match(page, /organizations\/azdevex\/settings\/apps\/new/);
  const bad = await handle(new Request(AUD + "/setup/callback?code=abc&state=wrong"), env, d);
  assert.equal(bad.status, 400);
  const ok = await handle(new Request(AUD + "/setup/callback?code=abc123&state=" + state), env, d);
  assert.equal(ok.status, 200);
  assert.match(await ok.text(), /installations\/new/);
  assert.doesNotMatch(JSON.stringify(store.m.get("app")), /BEGIN RSA/);
  assert.equal((await handle(new Request(AUD + "/setup"), env, d)).status, 410);
  assert.equal((await handle(new Request(AUD + "/setup/callback?code=abc123&state=" + state), env, d)).status, 410);
});


import { checkMintRequest, serviceInfo, serviceMint, serviceSetHook } from "../src/app.ts";
test("service mint: org permission token for the whole installation, narrowed permissions", async () => {
  const w = await world({}, [], { organization_self_hosted_runners: "write", metadata: "read", actions: "write" }, undefined, "selected");
  const r = await serviceMint(w.d, env, { owner: "azdevex", permissions: { organization_self_hosted_runners: "write" } });
  assert.deepEqual(r.permissions, { organization_self_hosted_runners: "write" });
  const req = w.gh.calls.filter((c) => c.url.endsWith("/access_tokens")).at(-1)!;
  assert.deepEqual(req.body, { permissions: { organization_self_hosted_runners: "write" } });
});
test("service mint: repo-narrowed token", async () => {
  const w = await world({}, ["host"], { actions: "write", metadata: "read" });
  await serviceMint(w.d, env, { owner: "azdevex", repositories: ["host"], permissions: { actions: "write" } });
  assert.deepEqual(w.gh.calls.filter((c) => c.url.endsWith("/access_tokens")).at(-1)!.body, { repositories: ["host"], permissions: { actions: "write" } });
});
test("service mint: refuses permissions outside the allow list or above their cap, and bad input", async () => {
  for (const q of [
    { owner: "azdevex", permissions: { administration: "write" } },
    { owner: "azdevex", permissions: { contents: "write" } },
    { owner: "azdevex", repositories: ["sweep-host"], permissions: { contents: "write" } },   // no allowlist in this call: refused
    { owner: "azdevex", permissions: { workflows: "read" } },
    { owner: "azdevex", permissions: { secrets: "read" } },
    { owner: "azdevex", permissions: {} },
    { owner: "a/b", permissions: { actions: "read" } },
    { owner: "azdevex", repositories: [], permissions: { actions: "read" } },
    { owner: "azdevex", repositories: ["../x"], permissions: { actions: "read" } },
    { owner: "azdevex", permissions: { actions: "admin" } },
    null,
  ]) assert.throws(() => checkMintRequest(q), (e: any) => typeof e.reason === "string" && e.status >= 400);
});
test("service mint: refuses when the installation lacks the permission, naming it", async () => {
  const w = await world({}, [], { metadata: "read" });
  await assert.rejects(serviceMint(w.d, env, { owner: "azdevex", permissions: { organization_self_hosted_runners: "write" } }), (e: any) => /organization_self_hosted_runners/.test(e.reason) && !/ghs_/.test(e.reason));
});
test("service mint: unknown owner is refused", async () => {
  const w = await world();
  await assert.rejects(serviceMint(w.d, env, { owner: "nobody", permissions: { actions: "read" } }), (e: any) => e.status === 403);
});
test("service api is not an HTTP route", async () => {
  const w = await world();
  for (const path of ["/mint", "/info", "/hook", "/service/mint"]) {
    const res = await handle(new Request(AUD + path, { method: "POST", body: "{}" }), env, w.d);
    assert.equal(res.status, 404);
  }
});
test("service setHook patches /app/hook/config and never returns the secret; info lists no secrets", async () => {
  const w = await world();
  const seen: any[] = [];
  const base = w.d.fetch;
  const d2 = { ...w.d, fetch: (async (u: any, i: any = {}) => {
    const url = String(u);
    if (url.endsWith("/app/hook/config")) { seen.push({ m: i.method, b: JSON.parse(i.body), a: i.headers.authorization }); return new Response(JSON.stringify({ url: "https://r.example/hook", content_type: "json", secret: "********" }), { status: 200 }); }
    if (url.endsWith("/app")) return new Response(JSON.stringify({ permissions: { actions: "read" }, events: ["workflow_job"] }), { status: 200 });
    return base(u, i);
  }) as typeof fetch };
  const out = await serviceSetHook(d2, env, { url: "https://r.example/hook", secret: "x".repeat(32) });
  assert.deepEqual(out, { url: "https://r.example/hook", content_type: "json" });
  assert.equal(seen[0].m, "PATCH"); assert.equal(seen[0].b.secret, "x".repeat(32)); assert.match(seen[0].a, /^Bearer ey/);
  await assert.rejects(serviceSetHook(d2, env, { url: "http://r.example", secret: "x".repeat(32) }), (e: any) => e.status === 400);
  await assert.rejects(serviceSetHook(d2, env, { url: "https://r.example/h", secret: "short" }), (e: any) => e.status === 400);
  const info = await serviceInfo(d2, env, "azdevex");
  assert.deepEqual(info.app.events, ["workflow_job"]);
  assert.equal(info.installation.id, 1);
});

test("service mint: contents/workflows write only on explicitly named relay host repos from the allowlist", () => {
  const env2 = { KEY_SECRET: "x", RELAY_WRITE_REPOS: "azdevex/sweep-host,RefOpsTest/relay-host" } as any;
  const ok = checkMintRequest({ owner: "azdevex", repositories: ["sweep-host"], permissions: { contents: "write", workflows: "write", metadata: "read" } }, env2);
  assert.deepEqual(ok.permissions, { contents: "write", workflows: "write", metadata: "read" });
  for (const q of [
    { owner: "azdevex", permissions: { contents: "write" } },                                              // whole installation
    { owner: "azdevex", repositories: ["sts"], permissions: { contents: "write" } },                       // not a host repo
    { owner: "azdevex", repositories: ["sweep-host", "sts"], permissions: { workflows: "write" } },
    { owner: "azdevex", repositories: ["sweep-host"], permissions: { workflows: "admin" } },
    { owner: "azdevex", repositories: ["sweep-host"], permissions: { administration: "write" } },
    { owner: "azdevex", repositories: ["sweep-host"], permissions: { secrets: "write" } },
  ]) assert.throws(() => checkMintRequest(q, env2), (e: any) => e.status >= 400);
  assert.deepEqual(checkMintRequest({ owner: "azdevex", permissions: { contents: "read" } }, env2).permissions, { contents: "read" });
});
