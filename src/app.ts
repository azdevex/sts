import { verifyOidc, peekKid, type Claims } from "./oidc.ts";
import { appJwt, decryptText, encryptText, fromB64, toB64 } from "./keys.ts";
import { checkClaims, checkUser, parseRule, resolvePermissions, RuleError, targetAllowed, type Rule } from "./rules.ts";

export interface Store { get(k: string): Promise<any>; put(k: string, v: any): Promise<void>; take(k: string): Promise<any> }
export interface Env { KEY_SECRET: string; SETUP_OWNER?: string; AUDIENCE?: string; RELAY_WRITE_REPOS?: string }
export interface Deps { fetch: typeof fetch; store: Store; now: () => number }

class Denied extends Error {
  status: number; reason: string;
  constructor(status: number, reason: string) { super(reason); this.status = status; this.reason = reason; }
}

const API = "https://api.github.com";
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const html = (status: number, body: string) => new Response("<!doctype html><meta charset=utf-8><title>azdevex-sts</title><body style='font-family:sans-serif;max-width:40em;margin:2em auto'>" + body, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");

async function gh(d: Deps, path: string, o: { method?: string; token?: string; body?: unknown; raw?: boolean; base?: string; rawBody?: BodyInit; contentType?: string } = {}) {
  const headers: Record<string, string> = { accept: o.raw ? "application/vnd.github.raw+json" : "application/vnd.github+json", "user-agent": "azdevex-sts", "x-github-api-version": "2022-11-28" };
  if (o.token) headers.authorization = "Bearer " + o.token;
  let body: BodyInit | undefined = o.rawBody;
  if (o.body !== undefined) { headers["content-type"] = "application/json"; body = JSON.stringify(o.body); }
  if (o.contentType) headers["content-type"] = o.contentType;
  return d.fetch((o.base ?? API) + path, { method: o.method ?? "GET", headers, body });
}

async function loadApp(d: Deps, env: Env): Promise<{ id: number; slug: string; pem: string } | null> {
  const rec = await d.store.get("app");
  if (!rec) return null;
  return { id: rec.id, slug: rec.slug, pem: await decryptText(env.KEY_SECRET, rec.key) };
}

async function installToken(d: Deps, env: Env, owner: string, repos: string[] | null, perms: Record<string, string>, anyRepos = false) {
  const app = await loadApp(d, env);
  if (!app) throw new Denied(503, "the broker's GitHub App has not been created yet");
  const jwt = await appJwt(app.pem, app.id, d.now());
  let r = await gh(d, "/orgs/" + owner + "/installation", { token: jwt });
  if (r.status === 404) r = await gh(d, "/users/" + owner + "/installation", { token: jwt });
  if (!r.ok) throw new Denied(403, "the GitHub App is not installed on " + owner);
  const inst: any = await r.json();
  const held: Record<string, string> = inst.permissions ?? {};
  for (const [k, v] of Object.entries(perms)) {
    const h = held[k];
    if (!h || (v === "write" && h !== "write")) throw new Denied(403, "the GitHub App installation on " + owner + " does not have permission " + k + ": " + v + (h ? " (it has " + k + ": " + h + ")" : "") + "; the owner must grant it to the app and accept the change");
  }
  const t = await gh(d, "/app/installations/" + inst.id + "/access_tokens", { method: "POST", token: jwt, body: repos ? { repositories: repos, permissions: perms } : { permissions: perms } });
  if (!t.ok) throw new Denied(403, "the GitHub App installation does not cover " + owner + (repos ? "/" + repos.join(", ") : ""));
  const j: any = await t.json();
  if (!repos && !anyRepos && inst.repository_selection !== "all") throw new Denied(403, "the GitHub App is installed on selected repositories of " + owner + "; creating repositories needs the installation to cover all repositories");
  return { token: j.token as string, expires_at: j.expires_at as string, permissions: j.permissions as Record<string, string> };
}

async function getFile(d: Deps, token: string, owner: string, repo: string, path: string): Promise<string | null> {
  const r = await gh(d, "/repos/" + owner + "/" + repo + "/contents/" + path, { token, raw: true });
  if (r.status === 404) return null;
  if (!r.ok) throw new Denied(502, "could not read rule file");
  return r.text();
}

async function loadRule(d: Deps, env: Env, owner: string, repo: string, name: string, centralOnly = false): Promise<{ rule: Rule; source: string }> {
  try {
    if (repo !== ".github" && !centralOnly) {
      try {
        const t = await installToken(d, env, owner, [repo], { contents: "read" });
        const text = await getFile(d, t.token, owner, repo, ".github/sts/" + name + ".yaml");
        if (text !== null) return { rule: parseRule(text, false), source: owner + "/" + repo + ":.github/sts/" + name + ".yaml" };
      } catch (e) { if (!(e instanceof Denied) || e.status === 502) throw e; }
    }
    const t = await installToken(d, env, owner, [".github"], { contents: "read" }).catch((e) => {
      if (e instanceof Denied && e.status === 403) throw new Denied(404, "no rule named " + name + " in " + owner + "/" + repo + ", and the rules repo " + owner + "/.github is not readable by the app (" + e.reason + ")");
      throw e;
    });
    const text = await getFile(d, t.token, owner, ".github", ".github/sts/" + name + ".yaml");
    if (text === null) throw new Denied(404, "no rule named " + name + " for " + owner + "/" + repo);
    const rule = parseRule(text, true);
    if (!centralOnly && !targetAllowed(rule, repo)) throw new Denied(403, "rule " + name + " does not apply to target " + owner + "/" + repo);
    return { rule, source: owner + "/.github:.github/sts/" + name + ".yaml" };
  } catch (e) {
    if (e instanceof RuleError) throw new Denied(403, "rule " + name + " is invalid: " + e.message);
    throw e;
  }
}

export type Caller = { kind: "workflow"; claims: Claims } | { kind: "user"; user: { login: string; id: number } };
const looksLikeJwt = (t: string) => t.split(".").length === 3 && t.startsWith("ey");

// A bearer that is not a JWT is a GitHub user token: identify the user, keep nothing, ignore the token's scopes.
async function authenticateUser(d: Deps, token: string): Promise<Caller> {
  const r = await gh(d, "/user", { token });
  if (r.status === 401 || r.status === 403) throw new Denied(401, "GitHub does not accept this user token");
  if (!r.ok) throw new Denied(502, "could not identify the GitHub user");
  const u: any = await r.json();
  if (typeof u.login !== "string" || !Number.isInteger(u.id) || u.type !== "User") throw new Denied(401, "the token does not identify a GitHub user");
  return { kind: "user", user: { login: u.login, id: u.id } };
}

let jwksCache: { keys: any[]; at: number } | undefined;
async function authenticate(d: Deps, env: Env, req: Request): Promise<Caller> {
  const h = req.headers.get("authorization") ?? "";
  const m = /^Bearer (.+)$/i.exec(h);
  if (!m) throw new Denied(401, "missing bearer OIDC token");
  if (!looksLikeJwt(m[1])) return authenticateUser(d, m[1]);
  const audience = env.AUDIENCE ?? new URL(req.url).origin;
  const kid = peekKid(m[1]);
  if (!jwksCache || d.now() - jwksCache.at > 600 || !jwksCache.keys.some((k) => k.kid === kid)) {
    const r = await d.fetch("https://token.actions.githubusercontent.com/.well-known/jwks", { headers: { "user-agent": "azdevex-sts" } });
    if (!r.ok) throw new Denied(502, "could not fetch the GitHub OIDC keys");
    jwksCache = { keys: ((await r.json()) as any).keys, at: d.now() };
  }
  try { return { kind: "workflow", claims: await verifyOidc(m[1], jwksCache, { now: d.now(), audience }) }; }
  catch (e: any) { throw new Denied(401, "invalid OIDC token: " + e.message); }
}

const TARGET = /^([A-Za-z0-9-]{1,39})\/([A-Za-z0-9._-]{1,100})$/;
const NAME = /^[A-Za-z0-9._-]{1,100}$/;

async function authorize(d: Deps, env: Env, req: Request, body: any, need: "token" | "release" | "create") {
  const caller = await authenticate(d, env, req);
  let owner: string, repo: string;
  if (need === "create") {
    if (typeof body?.owner !== "string" || !/^[A-Za-z0-9-]{1,39}$/.test(body.owner)) throw new Denied(400, "owner must be an organization login");
    owner = body.owner; repo = ".github";
  } else {
    const tm = typeof body?.target === "string" ? TARGET.exec(body.target) : null;
    if (!tm) throw new Denied(400, "target must be owner/repo");
    [, owner, repo] = tm;
  }
  if (typeof body.rule !== "string" || !NAME.test(body.rule)) throw new Denied(400, "rule must be a rule name");
  const { rule, source } = await loadRule(d, env, owner, repo, body.rule, need === "create");
  let why: string | undefined;
  const claims: Claims = caller.kind === "workflow" ? caller.claims : {};
  try { why = caller.kind === "user" ? checkUser(rule, caller.user) : checkClaims(rule, claims, owner); } catch (e) { if (e instanceof RuleError) throw new Denied(403, "rule " + body.rule + " is invalid: " + e.message); throw e; }
  if (why) throw new Denied(403, why);
  if (rule.default_branch && caller.kind === "workflow") {
    const cm = TARGET.exec(String(claims.repository ?? ""));
    if (!cm) throw new Denied(403, "token has no repository claim");
    const t = await installToken(d, env, cm[1], [cm[2]], { metadata: "read" }).catch(() => { throw new Denied(403, "cannot verify the default branch: the GitHub App has no access to caller repository " + claims.repository); });
    const r = await gh(d, "/repos/" + claims.repository, { token: t.token });
    if (!r.ok) throw new Denied(403, "cannot verify the default branch of " + claims.repository);
    const db = ((await r.json()) as any).default_branch;
    if (claims.ref !== "refs/heads/" + db) throw new Denied(403, "the rule requires the caller's default branch (" + db + "); this run is on " + claims.ref);
  }
  if (need === "create" && rule.repositories !== "create") throw new Denied(403, "the rule does not grant repositories: create");
  if (need === "release" && rule.releases !== "publish") throw new Denied(403, "the rule does not grant releases: publish");
  return { caller, claims, rule, source, owner, repo };
}

async function readBody(req: Request): Promise<any> {
  try { return await req.json(); } catch { throw new Denied(400, "body must be JSON"); }
}

async function handleToken(d: Deps, env: Env, req: Request) {
  const body = await readBody(req);
  const a = await authorize(d, env, req, body, "token");
  const r = resolvePermissions(a.rule, body.permissions);
  if (!r.perms) throw new Denied(403, r.reason!);
  const t = await installToken(d, env, a.owner, [a.repo], r.perms);
  return json(200, { token: t.token, expires_at: t.expires_at, permissions: t.permissions, repository: a.owner + "/" + a.repo });
}

async function handleRelease(d: Deps, env: Env, req: Request) {
  const body = await readBody(req);
  const a = await authorize(d, env, req, body, "release");
  if (typeof body.tag !== "string" || !body.tag || body.tag.length > 200) throw new Denied(400, "tag is required");
  if (typeof body.commit !== "string" || !/^[0-9a-f]{40}$/.test(body.commit)) throw new Denied(400, "commit must be a full 40-character sha");
  const assets: { name: string; content_base64: string; content_type?: string }[] = body.assets ?? [];
  let total = 0;
  for (const x of assets) {
    if (!x || !NAME.test(String(x.name)) || typeof x.content_base64 !== "string") throw new Denied(400, "each asset needs a name and content_base64");
    total += x.content_base64.length;
  }
  if (total > 60_000_000) throw new Denied(413, "assets too large");
  const t = await installToken(d, env, a.owner, [a.repo], { contents: "write" });
  const base = "/repos/" + a.owner + "/" + a.repo + "/releases";
  const c = await gh(d, base, { method: "POST", token: t.token, body: { tag_name: body.tag, target_commitish: body.commit, name: body.name ?? body.tag, body: body.notes ?? "", draft: true, prerelease: body.prerelease === true } });
  if (!c.ok) throw new Denied(502, "GitHub refused to create the release (" + c.status + ")");
  const rel: any = await c.json();
  try {
    const out: { name: string; url: string }[] = [];
    for (const x of assets) {
      const u = await gh(d, "/repos/" + a.owner + "/" + a.repo + "/releases/" + rel.id + "/assets?name=" + encodeURIComponent(x.name), { method: "POST", token: t.token, base: "https://uploads.github.com", rawBody: fromB64(x.content_base64), contentType: x.content_type ?? "application/octet-stream" });
      if (!u.ok) throw new Error("upload " + u.status);
      out.push({ name: x.name, url: ((await u.json()) as any).browser_download_url });
    }
    let final = rel;
    if (body.draft !== true) {
      const p = await gh(d, base + "/" + rel.id, { method: "PATCH", token: t.token, body: { draft: false } });
      if (!p.ok) throw new Error("publish " + p.status);
      final = await p.json();
    }
    return json(200, { id: final.id, html_url: final.html_url, tag: final.tag_name, draft: final.draft === true, assets: out, rule: a.source });
  } catch {
    await gh(d, base + "/" + rel.id, { method: "DELETE", token: t.token });
    throw new Denied(502, "release could not be completed and was removed");
  }
}

async function handleCreateRepo(d: Deps, env: Env, req: Request) {
  const body = await readBody(req);
  const a = await authorize(d, env, req, body, "create");
  const name = body.name;
  if (typeof name !== "string" || !NAME.test(name) || name === "." || name === "..") throw new Denied(400, "name must be a repository name");
  const pat = a.rule.repo_name_pattern;
  if (pat !== undefined) {
    let ok = false;
    try { ok = new RegExp("^(?:" + pat + ")$").test(name); } catch { throw new Denied(403, "rule " + body.rule + " is invalid: bad repo_name_pattern"); }
    if (!ok) throw new Denied(403, "the repository name " + name + " does not match the rule's repo_name_pattern");
  }
  const vis = body.visibility ?? (a.rule.visibility === "public" ? "public" : "private");
  if (vis !== "private" && vis !== "public") throw new Denied(400, "visibility must be private or public");
  if (a.rule.visibility !== "any" && a.rule.visibility !== vis) throw new Denied(403, "the rule only allows " + a.rule.visibility + " repositories");
  const t = await installToken(d, env, a.owner, null, { administration: "write" });
  const r = await gh(d, "/orgs/" + a.owner + "/repos", { method: "POST", token: t.token, body: { name, private: vis === "private", description: typeof body.description === "string" ? body.description.slice(0, 300) : undefined, auto_init: body.auto_init === true } });
  if (r.status === 422) throw new Denied(409, "GitHub refused: the repository may already exist or the name is invalid");
  if (!r.ok) throw new Denied(502, "GitHub refused to create the repository (" + r.status + ")");
  const j: any = await r.json();
  return json(200, { full_name: j.full_name, html_url: j.html_url, private: j.private, rule: a.source });
}

// ---- setup (GitHub App manifest flow) ----
const closedPage = () => html(410, "<h1>Setup is closed</h1><p>The GitHub App has already been created.</p>");

async function handleSetup(d: Deps, env: Env, req: Request) {
  if (await d.store.get("app")) return closedPage();
  const url = new URL(req.url);
  const owner = env.SETUP_OWNER ?? "azdevex";
  const name = url.searchParams.get("name") ?? owner + "-sts";
  if (!/^[A-Za-z0-9 _-]{3,34}$/.test(name)) return html(400, "bad name");
  const state = toB64(crypto.getRandomValues(new Uint8Array(24))).replace(/[+/=]/g, "x");
  await d.store.put("state:" + state, { exp: d.now() + 900, name });
  const origin = url.origin;
  const manifest = {
    name, url: "https://github.com/" + owner + "/sts", redirect_url: origin + "/setup/callback", public: true,
    hook_attributes: { url: origin + "/webhook", active: false },
    default_permissions: { contents: "write", metadata: "read" }, default_events: [],
  };
  return html(200, `<h1>Create the ${esc(name)} GitHub App</h1>
<p>Click 1 of 2. Sign in to GitHub as an owner of <b>${esc(owner)}</b>, then press the button. GitHub shows a pre-filled page for a new app named <b>${esc(name)}</b> owned by ${esc(owner)} (Contents: read/write, Metadata: read, no webhook); confirm with <i>Create GitHub App</i>. GitHub then returns here and the broker stores the app's private key encrypted; nobody sees it.</p>
<form method="post" action="https://github.com/organizations/${esc(owner)}/settings/apps/new?state=${state}">
<input type="hidden" name="manifest" value="${esc(JSON.stringify(manifest))}"><button style="font-size:1.2em;padding:.5em 1em">Create the GitHub App</button></form>`);
}

async function handleCallback(d: Deps, env: Env, req: Request) {
  if (await d.store.get("app")) return closedPage();
  const url = new URL(req.url);
  const code = url.searchParams.get("code") ?? "", state = url.searchParams.get("state") ?? "";
  const st = await d.store.take("state:" + state);
  if (!st || st.exp < d.now() || !/^[A-Za-z0-9]+$/.test(code)) return html(400, "<h1>Invalid or expired setup link</h1><p>Open /setup again.</p>");
  const r = await gh(d, "/app-manifests/" + code + "/conversions", { method: "POST" });
  if (!r.ok) return html(502, "<h1>GitHub refused the manifest code</h1>");
  const j: any = await r.json();
  if (!j.id || !j.pem || !j.slug) return html(502, "<h1>Unexpected GitHub response</h1>");
  await d.store.put("app", { id: j.id, slug: j.slug, name: j.name, key: await encryptText(env.KEY_SECRET, j.pem) });
  return html(200, `<h1>App created: ${esc(String(j.name))} (id ${j.id})</h1>
<p>Click 2 of 2: <a href="https://github.com/apps/${esc(String(j.slug))}/installations/new">install the app</a> on the owner account and choose <b>Only select repositories</b>. The page grants Contents (read/write) and Metadata (read) on exactly the repositories you tick.</p><p>Setup is now closed.</p>`);
}

export async function handle(req: Request, env: Env, d: Deps): Promise<Response> {
  const url = new URL(req.url);
  try {
    if (url.pathname === "/setup" && req.method === "GET") return await handleSetup(d, env, req);
    if (url.pathname === "/setup/callback" && req.method === "GET") return await handleCallback(d, env, req);
    if (url.pathname === "/token" && req.method === "POST") return await handleToken(d, env, req);
    if (url.pathname === "/release" && req.method === "POST") return await handleRelease(d, env, req);
    if (url.pathname === "/repos" && req.method === "POST") return await handleCreateRepo(d, env, req);
    if (url.pathname === "/" ) { const app = await d.store.get("app"); return json(200, { service: "sts", app: app ? { id: app.id, slug: app.slug } : null, audience: env.AUDIENCE ?? url.origin }); }
    return json(404, { error: "not found" });
  } catch (e) {
    if (e instanceof Denied) return json(e.status, { error: e.status === 403 || e.status === 404 ? "denied" : "error", reason: e.reason });
    return json(500, { error: "error", reason: "internal error" });
  }
}


// ---- service-binding API (no HTTP route): used by the relay Worker through a Cloudflare service binding ----
// Only these permission names may be requested, each up to the given level. Anything else is refused.
export const SERVICE_PERMS: Record<string, "read" | "write"> = {
  actions: "write", contents: "read", metadata: "read", organization_self_hosted_runners: "write",
};
// contents and workflows may be WRITTEN through the binding only on named relay host repos: the request must list repositories explicitly
// (never the whole installation) and every one must be in the RELAY_WRITE_REPOS allowlist (owner/repo, comma separated, set in wrangler.toml).
export const HOST_WRITE_PERMS = ["contents", "workflows"];
const LOGIN = /^[A-Za-z0-9-]{1,39}$/;
const REPO_NAME = /^[A-Za-z0-9._-]{1,100}$/;

export function checkMintRequest(input: any, env?: Env): { owner: string; repositories: string[] | null; permissions: Record<string, string> } {
  if (!input || typeof input.owner !== "string" || !LOGIN.test(input.owner)) throw new Denied(400, "owner must be a login");
  let repositories: string[] | null = null;
  if (input.repositories !== undefined && input.repositories !== null) {
    if (!Array.isArray(input.repositories) || input.repositories.length < 1 || input.repositories.length > 10 || !input.repositories.every((r: any) => typeof r === "string" && REPO_NAME.test(r) && r !== "." && r !== "..")) throw new Denied(400, "repositories must be 1-10 repository names");
    repositories = input.repositories;
  }
  const p = input.permissions;
  if (!p || typeof p !== "object" || Array.isArray(p) || Object.keys(p).length === 0) throw new Denied(400, "permissions are required");
  for (const [k, v] of Object.entries(p)) {
    if (HOST_WRITE_PERMS.includes(k) && (v === "write" || k === "workflows")) {
      const allowed = new Set(String(env?.RELAY_WRITE_REPOS ?? "").toLowerCase().split(",").map((x) => x.trim()).filter(Boolean));
      if (v !== "read" && v !== "write") throw new Denied(400, "permission level must be read or write");
      if (!repositories || !repositories.every((r) => allowed.has((input.owner + "/" + r).toLowerCase()))) throw new Denied(403, "permission " + k + ": " + v + " is only for relay host repos named explicitly");
      continue;
    }
    const cap = SERVICE_PERMS[k];
    if (!cap) throw new Denied(403, "permission " + k + " cannot be requested through the service binding");
    if (v !== "read" && v !== "write") throw new Denied(400, "permission level must be read or write");
    if (v === "write" && cap !== "write") throw new Denied(403, "permission " + k + ": write cannot be requested through the service binding");
  }
  return { owner: input.owner, repositories, permissions: p as Record<string, string> };
}

/** Installation token for the owner, narrowed to the named repositories (or the whole installation) and permissions. */
export async function serviceMint(d: Deps, env: Env, input: unknown) {
  const q = checkMintRequest(input, env);
  const t = await installToken(d, env, q.owner, q.repositories, q.permissions, true);
  return { token: t.token, expires_at: t.expires_at, permissions: t.permissions };
}

/** What the app and one installation hold now (no secrets): to see whether the owner accepted a permission or event. */
export async function serviceInfo(d: Deps, env: Env, owner?: string) {
  const app = await loadApp(d, env);
  if (!app) throw new Denied(503, "the broker's GitHub App has not been created yet");
  const jwt = await appJwt(app.pem, app.id, d.now());
  const a = await gh(d, "/app", { token: jwt });
  const aj: any = a.ok ? await a.json() : {};
  const out: any = { app: { id: app.id, slug: app.slug, permissions: aj.permissions ?? null, events: aj.events ?? null } };
  if (owner) {
    if (!LOGIN.test(owner)) throw new Denied(400, "owner must be a login");
    let r = await gh(d, "/orgs/" + owner + "/installation", { token: jwt });
    if (r.status === 404) r = await gh(d, "/users/" + owner + "/installation", { token: jwt });
    if (r.ok) { const i: any = await r.json(); out.installation = { id: i.id, permissions: i.permissions, repository_selection: i.repository_selection, events: i.events }; }
    else out.installation = null;
  }
  return out;
}

/** Set the app webhook URL and secret (PATCH /app/hook/config with the app JWT). The secret is never returned or logged. */
export async function serviceSetHook(d: Deps, env: Env, input: any) {
  if (!input || typeof input.url !== "string" || !/^https:\/\/[^\s]+$/.test(input.url) || typeof input.secret !== "string" || input.secret.length < 16 || input.secret.length > 200) throw new Denied(400, "url (https) and secret (16-200 chars) are required");
  const app = await loadApp(d, env);
  if (!app) throw new Denied(503, "the broker's GitHub App has not been created yet");
  const jwt = await appJwt(app.pem, app.id, d.now());
  const r = await gh(d, "/app/hook/config", { method: "PATCH", token: jwt, body: { url: input.url, secret: input.secret, content_type: "json", insecure_ssl: "0" } });
  if (!r.ok) throw new Denied(502, "GitHub refused the webhook config (" + r.status + ")");
  const j: any = await r.json();
  return { url: j.url, content_type: j.content_type };
}
