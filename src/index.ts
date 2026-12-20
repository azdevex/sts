import { handle, type Store } from "./app.ts";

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

export default {
  async fetch(req: Request, env: any): Promise<Response> {
    const stub = env.STORE.get(env.STORE.idFromName("main"));
    const call = async (op: string, k: string, v?: any) => (await stub.fetch("https://store/", { method: "POST", body: JSON.stringify({ op, k, v }) })).json();
    const store: Store = { get: (k) => call("get", k), put: async (k, v) => { await call("put", k, v); }, take: (k) => call("take", k) };
    return handle(req, env, { fetch: (...a) => fetch(...a), store, now: () => Math.floor(Date.now() / 1000) });
  },
};

