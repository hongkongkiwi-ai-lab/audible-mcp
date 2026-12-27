import assert from "node:assert/strict";
import test from "node:test";
import { MAX_MCP_BODY_BYTES, readMcpBody } from "../src/request-body.ts";

function request(body, headers) {
  return new Request("https://example.com/mcp", { method: "POST", body, headers, duplex: "half" });
}

test("accepts the exact limit and decodes split UTF-8 characters", async () => {
  const text = "x".repeat(MAX_MCP_BODY_BYTES - 3) + "書";
  const bytes = new TextEncoder().encode(text);
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(bytes.slice(0, -1));
      controller.enqueue(bytes.slice(-1));
      controller.close();
    },
  });
  assert.equal(await readMcpBody(request(stream)), text);
});

test("rejects oversized declared bodies without reading", async () => {
  const req = request("{}", { "Content-Length": String(MAX_MCP_BODY_BYTES + 1) });
  assert.equal(await readMcpBody(req), null);
  assert.equal(req.bodyUsed, false);
});

test("cancels an oversized stream without a declared length", async () => {
  let cancelled = false;
  const stream = new ReadableStream({
    pull(controller) { controller.enqueue(new Uint8Array(65536)); },
    cancel() { cancelled = true; },
  });
  assert.equal(await readMcpBody(request(stream)), null);
  assert.equal(cancelled, true);
});
