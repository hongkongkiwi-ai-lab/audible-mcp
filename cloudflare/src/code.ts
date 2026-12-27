import { RpcTarget, type WorkerEntrypoint } from "cloudflare:workers";
import { catalog, execute, search, tools } from "./context.ts";
import type { Env } from "./types";

type Dispatch = (body: string) => Promise<string | undefined | null>;
type Message = {
  jsonrpc: string;
  id?: number | string;
  method: string;
  params?: { name: string; arguments?: Record<string, unknown> };
};

// Only this capability crosses the isolate boundary. Keep credentials, raw
// replies, policy checks, counters and expiry in the parent Worker.
class Reads extends RpcTarget {
  #invoke: (name: string, args: string) => Promise<string>;
  constructor(invoke: (name: string, args: string) => Promise<string>) {
    super();
    this.#invoke = invoke;
  }
  async read(name: string, args: string) {
    if (
      typeof name !== "string" ||
      typeof args !== "string" ||
      args.length > 16384
    )
      throw Error("Invalid call");
    return this.#invoke(name, args);
  }
}

interface Runner extends WorkerEntrypoint {
  run(api: Reads, previous: string): Promise<string>;
}

async function sandbox(env: Env, code: string, previous: unknown, api: Reads) {
  const script = `import {WorkerEntrypoint} from "cloudflare:workers";
    import task from "./task.js";
    export default class extends WorkerEntrypoint {
      async run(api, prior){
        const audible=new Proxy(Object.create(null),{get:(_,name)=>async(args={})=>
          JSON.parse(await api.read(name,JSON.stringify(args)))});
        const result=await task(audible,JSON.parse(prior));
        return JSON.stringify(result);
      }
    }`;
  const worker = env.LOADER.load({
    compatibilityDate: "2026-01-01",
    mainModule: "main.js",
    globalOutbound: null,
    limits: { cpuMs: 100, subRequests: 16 },
    modules: {
      "main.js": script,
      "task.js":
        "export default async function(audible,previous){\n" + code + "\n}",
    },
  });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([
      worker.getEntrypoint<Runner>().run(api, JSON.stringify(previous ?? null)),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(Error("Timeout")), 20000);
      }),
    ]);
    if (typeof result !== "string" || result.length > 524288)
      throw Error("Invalid result");
    return JSON.parse(result);
  } catch {
    throw Error(
      "Execution failed. Check syntax, return a small JSON value, and use only discovered reads within 20 seconds.",
    );
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export async function codeRequest(
  body: string,
  env: Env,
  scope: string,
  dispatch: Dispatch,
) {
  let input;
  try {
    input = JSON.parse(body);
  } catch {
    throw Error("Invalid JSON-RPC");
  }
  const batch = Array.isArray(input);
  const messages: Message[] = batch ? input : [input];
  if (!messages.length || messages.length > 16)
    throw Error("Invalid JSON-RPC batch");
  const responses = [];
  let remaining = 12;
  async function rpc(method: string, params = {}) {
    const raw = await dispatch(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    );
    if (!raw) throw Error("Missing response");
    return JSON.parse(raw);
  }
  const available = catalog((await rpc("tools/list")).result.tools);
  for (const msg of messages) {
    if (
      !msg ||
      msg.jsonrpc !== "2.0" ||
      typeof msg.method !== "string" ||
      (msg.id !== undefined &&
        typeof msg.id !== "number" &&
        typeof msg.id !== "string")
    )
      throw Error("Invalid JSON-RPC");
    if (msg.method !== "tools/list" && msg.method !== "tools/call") {
      const raw = await dispatch(JSON.stringify(msg));
      if (raw) {
        const reply = JSON.parse(raw);
        if (msg.method === "initialize" && reply.result)
          reply.result.instructions =
            "Search Audible read signatures, then execute JS with audible.<name>({profile,...}). Return only relevant fields. Use ?mode=lazy for edits and book downloads.";
        responses.push(reply);
      }
      continue;
    }
    if (msg.id === undefined) continue;
    const base = { jsonrpc: "2.0", id: msg.id };
    if (msg.method === "tools/list") {
      responses.push({ ...base, result: { tools } });
      continue;
    }
    const name = msg.params?.name;
    const args = msg.params?.arguments ?? {};
    if (name !== "execute" && name !== "search") {
      responses.push({
        ...base,
        error: { code: -32602, message: "Use search or execute" },
      });
      continue;
    }
    try {
      if (typeof args !== "object" || Array.isArray(args))
        throw Error("Expected object arguments");
      const result =
        name === "search"
          ? search(available, args.query as string, args.cursor as number)
          : await execute(env, scope, args, async (code, previous) => {
              let active = true;
              const api = new Reads(async (name, json) => {
                if (
                  !active ||
                  --remaining < 0 ||
                  !available.some((t) => t.name === name)
                )
                  throw Error("Read unavailable");
                try {
                  const params = JSON.parse(json);
                  if (
                    !params ||
                    typeof params !== "object" ||
                    Array.isArray(params)
                  )
                    throw Error();
                  if (
                    params.limit !== undefined &&
                    (!Number.isInteger(params.limit) ||
                      params.limit < 1 ||
                      params.limit > 100)
                  )
                    throw Error();
                  if (name === "get_library" && Array.isArray(params.profiles)) {
                    remaining -= Math.max(0, params.profiles.length - 1);
                    if (remaining < 0) throw Error("Read unavailable");
                  }
                  const reply = await rpc("tools/call", {
                    name,
                    arguments: params,
                  });
                  if (reply.error || reply.result.isError) throw Error();
                  const text = reply.result.content[0].text;
                  if (typeof text !== "string" || text.length > 1048576)
                    throw Error();
                  return text;
                } catch {
                  throw Error("Audible read failed");
                }
              });
              try {
                return await sandbox(env, code, previous, api);
              } finally {
                active = false;
              }
            });
      responses.push({
        ...base,
        result: { content: [{ type: "text", text: JSON.stringify(result) }] },
      });
    } catch (e) {
      responses.push({
        ...base,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: e instanceof Error ? e.message : "Invalid call",
            },
          ],
        },
      });
    }
  }
  return responses.length
    ? JSON.stringify(batch ? responses : responses[0])
    : undefined;
}
