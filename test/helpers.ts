import { generateKeyPairSync } from "node:crypto";

const b64 = (o: any) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
export const oidcKeys = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
export const oidcJwks = { keys: [{ ...(await crypto.subtle.exportKey("jwk", oidcKeys.publicKey) as any), kid: "k1" }] };
export async function signOidc(claims: any, key = oidcKeys.privateKey, kid = "k1") {
  const head = b64({ alg: "RS256", kid }), body = b64(claims);
  const sig = Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(head + "." + body))).toString("base64url");
  return head + "." + body + "." + sig;
}
export const NOW = 1_800_000_000;
export const AUD = "https://sts.test";
export const claimsFor = (repo: string, ref = "refs/heads/main", extra: any = {}) => ({
  iss: "https://token.actions.githubusercontent.com", aud: AUD, exp: NOW + 300, nbf: NOW - 10,
  sub: "repo:" + repo + ":ref:" + ref, repository: repo, repository_owner: repo.split("/")[0], ref,
  job_workflow_ref: repo + "/.github/workflows/release.yml@" + ref, ...extra,
});
export const appPem = generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs1", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });

export const ORG_RULE = `targets: "*"
subject_pattern: 'repo:\${owner}(@[0-9]+)?/[^:@]+(@[0-9]+)?:ref:refs/heads/.*'
claim_pattern:
  repository_owner: '\${owner}'
default_branch: true
releases: publish
`;
export const NARROW_RULE = `targets: sts-check-public
subject: repo:azdevex/sts-check-private:ref:refs/heads/main
claim_pattern:
  job_workflow_ref: 'azdevex/sts-check-private/\\.github/workflows/release\\.yml@refs/heads/main'
permissions:
  contents: write
`;

export function fakeGithub(o: { files: Record<string, string>; installed: string[]; defaults?: Record<string, string>; held?: Record<string, string>; orgs?: string[]; selection?: string }) {
  const calls: { method: string; url: string; body?: any }[] = [];
  const store = new Map<string, any>();
  const f = async (input: any, init: any = {}): Promise<Response> => {
    const url = new URL(typeof input === "string" ? input : input.url);
    const method = init.method ?? "GET";
    const isJson = typeof init.body === "string";
    calls.push({ method, url: url.href, body: isJson ? JSON.parse(init.body) : init.body });
    const J = (s: number, b: any) => new Response(JSON.stringify(b), { status: s, headers: { "content-type": "application/json" } });
    const p = url.pathname;
    if (url.host === "token.actions.githubusercontent.com") return J(200, oidcJwks);
    if (p === "/user") {
      const m2 = /^Bearer ghu_([a-z0-9-]+)_(\d+)$/.exec(String((init.headers ?? {}).authorization ?? ""));
      return m2 ? J(200, { login: m2[1], id: Number(m2[2]), type: "User" }) : J(401, { message: "Bad credentials" });
    }
    let m: RegExpExecArray | null;
    if ((m = /^\/orgs\/([^/]+)\/installation$/.exec(p))) return (o.orgs ?? ["azdevex"]).includes(m[1]) ? J(200, { id: 1, repository_selection: o.selection ?? "all", permissions: o.held ?? { contents: "write", metadata: "read" } }) : J(404, {});
    if (/^\/users\/[^/]+\/installation$/.test(p)) return J(404, {});
    if (method === "POST" && p === "/app/installations/1/access_tokens") {
      const b = JSON.parse(init.body);
      for (const r of b.repositories ?? []) if (!o.installed.includes(r)) return J(422, { message: "not installed" });
      return J(201, { token: "ghs_" + (b.repositories ?? ["ALL"]).join("+") + "_" + Object.entries(b.permissions).join(","), expires_at: "2026-12-20T20:00:00Z", permissions: b.permissions });
    }
    if (method === "POST" && (m = /^\/orgs\/([^/]+)\/repos$/.exec(p))) { const b = JSON.parse(init.body); if (b.name === "exists") return J(422, {}); return J(201, { full_name: m[1] + "/" + b.name, html_url: "https://github.com/" + m[1] + "/" + b.name, private: b.private }); }
    if ((m = /^\/repos\/([^/]+)\/([^/]+)\/contents\/(.+)$/.exec(p))) {
      const t = o.files[m[1] + "/" + m[2] + ":" + m[3]];
      return t === undefined ? J(404, {}) : new Response(t, { status: 200 });
    }
    if ((m = /^\/repos\/([^/]+)\/([^/]+)$/.exec(p))) return J(200, { default_branch: o.defaults?.[m[1] + "/" + m[2]] ?? "main" });
    if (method === "POST" && /^\/repos\/[^/]+\/[^/]+\/releases$/.test(p)) { const b = JSON.parse(init.body); store.set("rel", b); return J(201, { id: 77, tag_name: b.tag_name, draft: true, html_url: "https://github.com/x/y/releases/tag/" + b.tag_name }); }
    if (method === "POST" && /\/releases\/77\/assets$/.test(p)) return J(201, { browser_download_url: "https://github.com/x/y/releases/download/t/" + url.searchParams.get("name") });
    if (method === "PATCH" && /\/releases\/77$/.test(p)) return J(200, { id: 77, tag_name: store.get("rel").tag_name, draft: false, html_url: "https://github.com/x/y/releases/tag/" + store.get("rel").tag_name });
    if (method === "DELETE") return J(204, {});
    return J(404, { message: "unmocked " + method + " " + p });
  };
  return { fetch: f as typeof fetch, calls };
}

