import { WorkerEntrypoint } from "cloudflare:workers";
import { handle, serviceInfo, serviceMint, serviceSetHook, type Deps, type Store } from "./app.ts";

export class StoreDO {
  state: DurableObjectState;
  constructor(state: DurableObjectState) { this.state = state; }
  async fetch(req: Request): Promise<Response> {
    const { op, k, v } = (await req.json()) as any;
    const s = this.state.storage;
    if (op === "get") return Response.json((await s.get(k)) ?? null);
    if (op === "put") { await s.put(k, v); return Response.json(true); }
    if (op === "take") { const x = (await s.get(k)) ?? null; if (x !== null) await s.delete(k); return Response.json(x); }
    return new Response("bad op", { status: 400 });
  }
}

function deps(env: any): Deps {
  const stub = env.STORE.get(env.STORE.idFromName("main"));
  const call = async (op: string, k: string, v?: any) => (await stub.fetch("https://store/", { method: "POST", body: JSON.stringify({ op, k, v }) })).json();
  const store: Store = { get: (k) => call("get", k), put: async (k, v) => { await call("put", k, v); }, take: (k) => call("take", k) };
  return { fetch: (...a) => fetch(...a), store, now: () => Math.floor(Date.now() / 1000) };
}

// RPC entrypoint: reachable only through a service binding (`entrypoint = "Broker"`), never over HTTP.
// Errors are rethrown with a plain message (no tokens in them).
const wrap = async <T>(f: () => Promise<T>): Promise<T> => {
  try { return await f(); } catch (e: any) { throw new Error(typeof e?.reason === "string" ? e.reason : "internal error"); }
};
export class Broker extends WorkerEntrypoint<any> {
  mint(input: unknown) { return wrap(() => serviceMint(deps(this.env), this.env, input)); }
  info(owner?: string) { return wrap(() => serviceInfo(deps(this.env), this.env, owner)); }
  setHook(input: unknown) { return wrap(() => serviceSetHook(deps(this.env), this.env, input)); }
}

export default {
  async fetch(req: Request, env: any): Promise<Response> {
    return handle(req, env, deps(env));
  },
};
