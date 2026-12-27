import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { initSync, handle_mcp_request, server_version } from "../wasm/audible_mcp_wasm.js";

initSync({ module: readFileSync(new URL("../wasm/audible_mcp_wasm_bg.wasm", import.meta.url)) });

test("Worker and WASM versions match", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(server_version(), pkg.version);
});

test("WASM discovery follows lazy mode changes within one isolate", async () => {
  const batch = ["tools/list", "prompts/list", "resources/templates/list"].map(
    (method, id) => ({ jsonrpc: "2.0", id, method, params: {} }),
  );
  for (const lazy of [false, true, false]) {
    const response = await handle_mcp_request(JSON.stringify(batch), undefined, undefined, undefined, lazy);
    const [tools, prompts, templates] = JSON.parse(response);
    assert.equal(tools.result.tools.length, lazy ? 3 : 60);
    assert.equal(prompts.result.prompts.length, 4);
    assert.equal(templates.result.resourceTemplates.length, 5);
  }
});
