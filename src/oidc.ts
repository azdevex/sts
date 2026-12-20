// GitHub Actions OIDC verification: signature (RS256 against the issuer's JWKS) and standard claims.
// Adapted from the runneragent Worker; repository/ref policy lives in the rules here, not in this function.
export type Claims = Record<string, any>;
export const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";

export function b64urlToBytes(s: string): Uint8Array {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  s += "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const dec = (s: string) => JSON.parse(new TextDecoder().decode(b64urlToBytes(s)));

export function peekKid(token: string): string | undefined {
  try { return dec(token.split(".")[0]).kid; } catch { return undefined; }
}

export async function verifyOidc(token: string, jwks: { keys: any[] }, e: { now: number; audience: string }): Promise<Claims> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  const header = dec(parts[0]);
  if (header.alg !== "RS256") throw new Error("bad alg");
  const jwk = jwks.keys.find((k) => k.kid === header.kid && k.kty === "RSA");
  if (!jwk) throw new Error("unknown key");
  const key = await crypto.subtle.importKey("jwk", { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlToBytes(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
  if (!ok) throw new Error("bad signature");
  const c: Claims = dec(parts[1]);
  if (c.iss !== GITHUB_ISSUER) throw new Error("bad issuer");
  const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
  if (!aud.includes(e.audience)) throw new Error("bad audience");
  if (typeof c.exp !== "number" || c.exp + 60 < e.now) throw new Error("expired");
  if (typeof c.nbf === "number" && c.nbf - 60 > e.now) throw new Error("not yet valid");
  return c;
}

