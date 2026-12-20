import { test } from "node:test";
import assert from "node:assert/strict";
import { createSign, createPublicKey, createVerify } from "node:crypto";
import { verifyOidc } from "../src/oidc.ts";
import { appJwt, decryptText, encryptText } from "../src/keys.ts";
import { checkClaims, checkUser, parseRule, resolvePermissions, RuleError, targetAllowed } from "../src/rules.ts";
import { AUD, NOW, appPem, claimsFor, oidcJwks, oidcKeys, signOidc, ORG_RULE, NARROW_RULE } from "./helpers.ts";

const expect = { now: NOW, audience: AUD };
test("valid OIDC token passes", async () => assert.equal((await verifyOidc(await signOidc(claimsFor("a/b")), oidcJwks, expect)).repository, "a/b"));
for (const [name, patch] of Object.entries({ audience: { aud: "x" }, issuer: { iss: "https://evil" }, expired: { exp: NOW - 1000 }, notyet: { nbf: NOW + 1000 } }))
  test("OIDC rejects wrong " + name, async () => assert.rejects(verifyOidc(await signOidc({ ...claimsFor("a/b"), ...patch }), oidcJwks, expect)));
test("OIDC rejects bad signature and unknown kid", async () => {
  const other = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  await assert.rejects(verifyOidc(await signOidc(claimsFor("a/b"), other.privateKey), oidcJwks, expect));
  await assert.rejects(verifyOidc(await signOidc(claimsFor("a/b"), oidcKeys.privateKey, "nope"), oidcJwks, expect));
});

test("encryption round trip and wrong secret", async () => {
  const box = await encryptText("s1", "top secret");
  assert.notEqual(box.ct, "top secret");
  assert.equal(await decryptText("s1", box), "top secret");
  await assert.rejects(decryptText("s2", box));
});
test("app JWT from a PKCS#1 PEM verifies with the public key", async () => {
  const jwt = await appJwt(appPem.privateKey, 42, NOW);
  const [h, b, s] = jwt.split(".");
  const v = createVerify("RSA-SHA256").update(h + "." + b);
  assert.ok(v.verify(createPublicKey(appPem.publicKey), Buffer.from(s, "base64url")));
  const claims = JSON.parse(Buffer.from(b, "base64url").toString());
  assert.equal(claims.iss, "42"); assert.ok(claims.exp - claims.iat <= 600);
});

test("rules: parsing, scope and strictness", () => {
  const org = parseRule(ORG_RULE, true);
  assert.equal(org.targets, "*"); assert.equal(org.releases, "publish"); assert.ok(targetAllowed(org, "anything"));
  const narrow = parseRule(NARROW_RULE, true);
  assert.ok(targetAllowed(narrow, "sts-check-public")); assert.ok(!targetAllowed(narrow, "x"));
  assert.throws(() => parseRule("subject: a\n", true), RuleError);                      // central needs targets
  assert.throws(() => parseRule("subject: a\ntargets: x\n", false), RuleError);         // repo-level must not
  assert.throws(() => parseRule("targets: '*'\n", true), RuleError);                    // needs a subject
  assert.throws(() => parseRule("subject: a\ntargets: '*'\nbogus: 1\n", true), RuleError);
  assert.throws(() => parseRule("subject: a\ntargets: '*'\npermissions:\n  issues: write\n", true), RuleError); // not a rule permission
  assert.equal(parseRule("subject: a\ntargets: '*'\npermissions:\n  workflows: write\n  actions: read\n", true).permissions.workflows, "write");
  assert.equal(parseRule("subject: a\ntargets: '*'\npermissions:\n  packages: write\n", true).permissions.packages, "write");
  assert.throws(() => parseRule("subject: a\ntargets: '*'\npermissions:\n  metadata: write\n", true), RuleError);
});
test("rules: claim checks use full-match regex and ${owner}", () => {
  const org = parseRule(ORG_RULE, true);
  assert.equal(checkClaims(org, claimsFor("azdevex/x"), "azdevex"), undefined);
  assert.ok(checkClaims(org, claimsFor("azdevex2/x"), "azdevex"));
  assert.ok(checkClaims(org, claimsFor("azdevex/x", "refs/heads/m", { sub: "repo:azdevex/x:ref:refs/heads/m\nrepo:evil/y:ref:refs/heads/m" }), "azdevex"));
  const exact = parseRule("subject: abc\ntargets: '*'\n", true);
  assert.ok(checkClaims(exact, { iss: "https://token.actions.githubusercontent.com", sub: "abcd" }, "o"));
});
test("rules: users need login and numeric id", () => {
  const ok = parseRule("targets: x\nusers:\n  - {login: Foo, id: 5}\n", true);
  assert.equal(checkUser(ok, { login: "FOO", id: 5 }), undefined);
  assert.ok(checkUser(ok, { login: "foo", id: 6 }));
  assert.ok(checkUser(parseRule(NARROW_RULE, true), { login: "foo", id: 5 }));
  for (const bad of ["users: []", "users: [{login: foo}]", "users: [{login: foo, id: '5'}]", "users: [foo]"]) assert.throws(() => parseRule("targets: x\n" + bad + "\n", true), RuleError);
  assert.throws(() => parseRule("targets: x\nsubject: a\nusers: [{login: a, id: 1}]\n", false) && parseRule("users: [{login: a, id: 1}]\ntargets: x\n", false), RuleError);
});
test("rules: permission resolution", () => {
  const r = parseRule(NARROW_RULE, true);
  assert.deepEqual(resolvePermissions(r).perms, { contents: "write" });
  assert.deepEqual(resolvePermissions(r, { contents: "read" }).perms, { contents: "read" });
  assert.ok(resolvePermissions(r, { metadata: "read" }).reason);
  assert.ok(resolvePermissions(parseRule(ORG_RULE, true)).reason);
});

