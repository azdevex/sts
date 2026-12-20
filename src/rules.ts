// Rule files: octo-sts format (issuer, subject, subject_pattern, claim_pattern, permissions) plus
// documented extensions: targets, releases, default_branch, and ${owner} in patterns.
import { parse } from "yaml";
import { GITHUB_ISSUER, type Claims } from "./oidc.ts";

// Most a rule may ask for. The broker also checks each installation's actual grant at request time,
// so a permission the owner has not (yet) given the app is refused with a reason, not assumed.
export const APP_PERMISSIONS: Record<string, "read" | "write"> = { contents: "write", workflows: "write", actions: "write", packages: "write", pages: "write", secrets: "write", administration: "write", metadata: "read" };
const RANK: Record<string, number> = { read: 1, write: 2 };

export interface Rule {
  issuer: string;
  subject?: string;
  subject_pattern?: string;
  claim_pattern: Record<string, string>;
  permissions: Record<string, "read" | "write">;
  users?: { login: string; id: number }[];
  repositories?: "create";
  repo_name_pattern?: string;
  visibility?: "private" | "public" | "any";
  releases?: "publish";
  targets?: "*" | string[];
  default_branch?: boolean;
}
export class RuleError extends Error {}

const KEYS = new Set(["issuer", "subject", "subject_pattern", "claim_pattern", "permissions", "releases", "targets", "default_branch", "users", "repositories", "repo_name_pattern", "visibility"]);

export function parseRule(text: string, central: boolean): Rule {
  let doc: any;
  try { doc = parse(text); } catch { throw new RuleError("rule is not valid YAML"); }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new RuleError("rule must be a mapping");
  for (const k of Object.keys(doc)) if (!KEYS.has(k)) throw new RuleError("unknown rule key: " + k);
  const issuer = doc.issuer ?? GITHUB_ISSUER;
  if (typeof issuer !== "string") throw new RuleError("issuer must be a string");
  for (const k of ["subject", "subject_pattern"]) if (doc[k] !== undefined && typeof doc[k] !== "string") throw new RuleError(k + " must be a string");
  let users: Rule["users"];
  if (doc.users !== undefined) {
    if (!Array.isArray(doc.users) || !doc.users.length) throw new RuleError("users must be a non-empty list of {login, id}");
    users = doc.users.map((u: any) => {
      if (!u || typeof u.login !== "string" || !/^[A-Za-z0-9-]{1,39}$/.test(u.login) || !Number.isInteger(u.id) || u.id <= 0) throw new RuleError("each user needs login and numeric id");
      return { login: u.login.toLowerCase(), id: u.id as number };
    });
  }
  if (doc.subject === undefined && doc.subject_pattern === undefined && !users) throw new RuleError("rule needs subject, subject_pattern or users");
  const claim_pattern: Record<string, string> = {};
  for (const [k, v] of Object.entries(doc.claim_pattern ?? {})) {
    if (typeof v !== "string") throw new RuleError("claim_pattern values must be strings");
    claim_pattern[k] = v;
  }
  const permissions: Record<string, "read" | "write"> = {};
  for (const [k, v] of Object.entries(doc.permissions ?? {})) {
    if (!(k in APP_PERMISSIONS)) throw new RuleError("permission not available to this app: " + k);
    if (v !== "read" && v !== "write") throw new RuleError("permission level must be read or write: " + k);
    if (RANK[v as string] > RANK[APP_PERMISSIONS[k]]) throw new RuleError("rules cannot grant " + k + ": " + v);
    permissions[k] = v as "read" | "write";
  }
  if (doc.releases !== undefined && doc.releases !== "publish") throw new RuleError("releases must be 'publish'");
  if (doc.repositories !== undefined && doc.repositories !== "create") throw new RuleError("repositories must be 'create'");
  if (doc.repo_name_pattern !== undefined && (typeof doc.repo_name_pattern !== "string" || !doc.repositories)) throw new RuleError("repo_name_pattern needs repositories: create");
  if (doc.visibility !== undefined && (!["private", "public", "any"].includes(doc.visibility) || !doc.repositories)) throw new RuleError("visibility (private, public or any) needs repositories: create");
  if (doc.default_branch !== undefined && typeof doc.default_branch !== "boolean") throw new RuleError("default_branch must be true or false");
  let targets: Rule["targets"];
  if (central) {
    const t = doc.targets;
    if (t === undefined && doc.repositories === "create" && !Object.keys(permissions).length && !doc.releases) targets = undefined; // a create-only rule has no target repo
    else if (t === "*" || t === "all") targets = "*";
    else if (typeof t === "string") targets = [t];
    else if (Array.isArray(t) && t.length && t.every((x) => typeof x === "string")) targets = t;
    else throw new RuleError("a rule in the owner's .github repo must set targets: '*', a repo name, or a list of repo names");
    // Targets are repo names of the rule's own owner; anything with an owner part (or a pattern) is invalid.
    if (Array.isArray(targets) && !targets.every((x) => /^[A-Za-z0-9._-]{1,100}$/.test(x))) throw new RuleError("targets must be plain repo names of this owner, not owner/repo");
  } else if (doc.targets !== undefined) throw new RuleError("targets is only allowed in the owner's .github repo");
  return { issuer, subject: doc.subject, subject_pattern: doc.subject_pattern, claim_pattern, permissions, users, repositories: doc.repositories, repo_name_pattern: doc.repo_name_pattern, visibility: doc.visibility ?? (doc.repositories ? "private" : undefined), releases: doc.releases, targets, default_branch: doc.default_branch === true };
}

export const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const fullMatch = (pattern: string, owner: string, value: string) => {
  let re: RegExp;
  try { re = new RegExp("^(?:" + pattern.split("${owner}").join(escapeRe(owner)) + ")$"); } catch { throw new RuleError("invalid pattern: " + pattern); }
  return re.test(value);
};

export function targetAllowed(rule: Rule, repo: string): boolean {
  if (rule.targets === undefined) return false;
  return rule.targets === "*" || rule.targets.includes(repo);
}

/** A GitHub user caller: the rule must name both the login and the numeric id. */
export function checkUser(rule: Rule, user: { login: string; id: number }): string | undefined {
  if (!rule.users) return "the rule does not allow GitHub user callers";
  if (!rule.users.some((u) => u.id === user.id && u.login === user.login.toLowerCase())) return "this GitHub user is not named by the rule";
  return undefined;
}

/** Returns a denial reason, or undefined when the claims satisfy the rule. */
export function checkClaims(rule: Rule, claims: Claims, owner: string): string | undefined {
  if (rule.subject === undefined && rule.subject_pattern === undefined) return "the rule does not allow workflow callers";
  if (claims.iss !== rule.issuer) return "issuer does not match the rule";
  const sub = String(claims.sub ?? "");
  if (rule.subject !== undefined && rule.subject !== sub) return "subject does not match the rule";
  if (rule.subject_pattern !== undefined && !fullMatch(rule.subject_pattern, owner, sub)) return "subject does not match the rule's subject_pattern";
  for (const [k, p] of Object.entries(rule.claim_pattern)) {
    const v = claims[k];
    if (v === undefined || v === null || typeof v === "object") return "claim " + k + " is missing or not a scalar";
    if (!fullMatch(p, owner, String(v))) return "claim " + k + " does not match the rule";
  }
  return undefined;
}

/** Permissions a token request may get: the requested subset of the rule's (default: all of them). */
export function resolvePermissions(rule: Rule, requested?: Record<string, string>): { perms?: Record<string, string>; reason?: string } {
  if (!Object.keys(rule.permissions).length) return { reason: "this rule grants no token permissions" + (rule.releases ? " (it grants releases: publish only; use POST /release)" : "") };
  if (!requested) return { perms: { ...rule.permissions } };
  const perms: Record<string, string> = {};
  for (const [k, v] of Object.entries(requested)) {
    const have = rule.permissions[k];
    if (!have) return { reason: "the rule does not grant permission " + k };
    if (!(v in RANK) || RANK[v] > RANK[have]) return { reason: "the rule grants " + k + ": " + have + ", not " + v };
    perms[k] = v;
  }
  if (!Object.keys(perms).length) return { reason: "no permissions requested" };
  return { perms };
}

