import { test } from "node:test";
import assert from "node:assert/strict";
import { handle, type Store } from "../src/app.ts";
import { encryptText } from "../src/keys.ts";
import { AUD, NARROW_RULE, NOW, ORG_RULE, appPem, claimsFor, fakeGithub, signOidc } from "./helpers.ts";

const env = { KEY_SECRET: "test-secret", AUDIENCE: AUD };
const memStore = (): Store & { m: Map<string, any> } => {
  const m = new Map<string, any>();
  return { m, get: async (k) => m.get(k) ?? null, put: async (k, v) => { m.set(k, structuredClone(v)); }, take: async (k) => { const v = m.get(k) ?? null; m.delete(k); return v; } };
};
async function world(extra: Record<string, string> = {}, installed = ["sts-check-public", ".github", "sts-check-private"], held?: Record<string, string>) {
  const store = memStore();
  store.m.set("app", { id: 42, slug: "azdevex-sts", key: await encryptText(env.KEY_SECRET, appPem.privateKey) });
  const files = { "azdevex/.github:.github/sts/release-any.yaml": ORG_RULE, "azdevex/.github:.github/sts/publish-token.yaml": NARROW_RULE, ...extra };
  const gh = fakeGithub({ files, installed, held });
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

