// Key handling: encryption of the app key at rest (AES-GCM under a key derived from a Worker secret)
// and the GitHub App JWT (RS256) signed from the PEM GitHub issues (PKCS#1 or PKCS#8).
const enc = new TextEncoder();
export const toB64 = (b: Uint8Array) => { let s = ""; for (const x of b) s += String.fromCharCode(x); return btoa(s); };
export const fromB64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (b: Uint8Array) => toB64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function aesKey(secret: string) {
  const h = await crypto.subtle.digest("SHA-256", enc.encode("sts-app-key-v1:" + secret));
  return crypto.subtle.importKey("raw", h, "AES-GCM", false, ["encrypt", "decrypt"]);
}
export async function encryptText(secret: string, plain: string): Promise<{ iv: string; ct: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(secret), enc.encode(plain)));
  return { iv: toB64(iv), ct: toB64(ct) };
}
export async function decryptText(secret: string, box: { iv: string; ct: string }): Promise<string> {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(box.iv) }, await aesKey(secret), fromB64(box.ct));
  return new TextDecoder().decode(pt);
}

function derLen(n: number): number[] {
  if (n < 128) return [n];
  const b: number[] = [];
  while (n > 0) { b.unshift(n & 255); n >>= 8; }
  return [0x80 | b.length, ...b];
}
function der(tag: number, ...parts: ArrayLike<number>[]): number[] {
  const body: number[] = [];
  for (const p of parts) for (const x of Array.from(p)) body.push(x);
  return [tag, ...derLen(body.length), ...body];
}
export function pemToPkcs8(pem: string): Uint8Array {
  const m = /-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END \1-----/.exec(pem);
  if (!m) throw new Error("not a PEM key");
  const body = fromB64(m[2].replace(/\s+/g, ""));
  if (m[1] === "PRIVATE KEY") return body;
  if (m[1] !== "RSA PRIVATE KEY") throw new Error("unsupported key type");
  const algo = der(0x30, [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1], [5, 0]);
  return Uint8Array.from(der(0x30, [2, 1, 0], algo, der(4, body)));
}
export async function appJwt(pem: string, appId: string | number, now: number): Promise<string> {
  const key = await crypto.subtle.importKey("pkcs8", pemToPkcs8(pem), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const head = b64url(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const body = b64url(enc.encode(JSON.stringify({ iat: now - 60, exp: now + 540, iss: String(appId) })));
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(head + "." + body)));
  return head + "." + body + "." + b64url(sig);
}

