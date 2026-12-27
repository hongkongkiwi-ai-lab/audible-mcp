import assert from "node:assert/strict";
import test from "node:test";
import { getEncoding } from "js-tiktoken";
import { unstable_dev } from "wrangler";
import { mode, tools, execute } from "../src/context.ts";

test("hosted discovery defaults to code and respects explicit modes", () => {
  const url = "https://example.org/mcp";
  assert.equal(mode({}, url), "code");
  assert.equal(mode({ AUDIBLE_MCP_LAZY: "true" }, url), "lazy");
  assert.equal(mode({}, url + "?mode=standard"), "standard");
});

test("result references are encrypted, scoped and expire independently of storage TTL", async (t) => {
  const map = new Map();
  const env = { COOKIE_ENCRYPTION_KEY: "secret", OAUTH_KV: map };
  map.put = map.set;
  const { ref } = await execute(
    env,
    "one",
    { code: "example", save: true },
    async () => ["private-data"],
  );
  assert.ok(!map.get("result:" + ref).includes("private-data"));
  await assert.rejects(execute(env, "two", { ref }), /expired/);
  t.mock.method(Date, "now", () => new Date().getTime() + 301000);
  await assert.rejects(execute(env, "one", { ref }), /expired/);
});

test("real Dynamic Worker discovery, sandbox and paging", async (t) => {
  const worker = await unstable_dev("tests/sandbox-worker.ts", {
    config: "tests/sandbox.jsonc",
    local: true,
    port: 0,
    experimental: { disableExperimentalWarning: true },
  });
  t.after(() => worker.stop());
  const rpc = async (method, params) => {
    const response = await worker.fetch("/", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    return response.json();
  };
  const call = async (name, args) => {
    const { result } = await rpc("tools/call", { name, arguments: args });
    assert.ok(!result.isError, result.content[0].text);
    return JSON.parse(result.content[0].text);
  };
  const run = (code, args = {}) => call("execute", { code, ...args });
  assert.deepEqual((await rpc("tools/list")).result.tools, tools);
  assert.equal(
    (await rpc("tools/call", { name: "remove_from_library" })).error.code,
    -32602,
  );
  assert.match(
    (await call("search", { query: "unfinished" })).matches[0].signature,
    /^get_library/,
  );
  assert.equal((await call("search", {})).cursor, 5);
  const { data } = await run(
    'return Promise.all(["us","uk"].map(async profile=>(await audible.get_library({profile})).items[0].title))',
  );
  assert.deepEqual(data, ["us", "uk"]);
  for (const code of [
    'await fetch("https://example.com/"); return true',
    "return audible.remove_from_library({})",
    "return audible.download_book({})",
    "return audible.edit_books({})",
    'for(let i=0;i<7;i++)await audible.get_library({profiles:["us","uk"]})',
    "return audible.audible_api_request({})",
    "return audible.get_activation_bytes()",
    "for(let i=0;i<13;i++)await audible.get_library({})",
  ]) {
    const reply = await rpc("tools/call", {
      name: "execute",
      arguments: { code },
    });
    assert.equal(reply.result.isError, true);
  }
  const first = await run(
    'return Array.from({length:100},(_,i)=>({i,title:"測試"}))',
    { maxTokens: 256 },
  );
  assert.ok(Buffer.byteLength(JSON.stringify(first)) <= 256);
  const next = await call("execute", {
    ref: first.ref,
    cursor: first.cursor,
    maxTokens: 256,
  });
  assert.equal(next.data[0].i, first.data.length);
  assert.equal(
    (await run("return previous.length", { ref: first.ref })).data,
    100,
  );
  assert.equal(
    (
      await rpc("tools/call", {
        name: "execute",
        arguments: { code: "return 1", maxTokens: 12 },
      })
    ).result.isError,
    true,
  );
});

test("o200k_base discovery token regression budgets", async () => {
  const { initSync, handle_mcp_request } =
    await import("../wasm/audible_mcp_wasm.js");
  const { readFileSync } = await import("node:fs");
  initSync({ module: readFileSync("wasm/audible_mcp_wasm_bg.wasm") });
  const enc = getEncoding("o200k_base");
  const count = (value) => enc.encode(JSON.stringify(value)).length;
  const list = async (lazy) =>
    JSON.parse(
      await handle_mcp_request(
        JSON.stringify({ jsonrpc: "2.0", method: "tools/list", id: 1 }),
        undefined,
        undefined,
        undefined,
        lazy,
      ),
    ).result;
  const tokens = {
    standard: count(await list(false)),
    lazy: count(await list(true)),
    code: count({ tools }),
  };
  console.log("Discovery tokens", tokens);
  assert.ok(tokens.code < 500 && tokens.lazy < 450 && tokens.standard < 10500);
});
