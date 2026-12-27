import test from "node:test";
import assert from "node:assert/strict";
import { readAccount, saveAccount } from "../src/account.ts";
import { open, seal } from "../src/seal.ts";

test("credentials are encrypted, tied to an Access subject, and removable", async () => {
  const rows = new Map();
  const env = { COOKIE_ENCRYPTION_KEY: "fixture", OAUTH_KV: {
    get: k => rows.get(k), put: (k,v) => rows.set(k,v), delete: k => rows.delete(k)
  }};
  await saveAccount(env, "alice", "test-device-token");
  assert.equal(await readAccount(env, "alice"), "test-device-token");
  assert.equal(await readAccount(env, "bob"), null);
  const encrypted = [...rows.values()][0];
  assert.ok(!encrypted.includes("test-device-token"));
  rows.set("audible:v1:bob", encrypted);
  await assert.rejects(readAccount(env, "bob"));
  await saveAccount(env, "alice", null);
  assert.equal(await readAccount(env, "alice"), null);
});

test("Access and account cookies cannot be substituted", async () => {
  const token = await seal({ sub: "alice" }, "fixture", "access");
  assert.equal(await open(token, "fixture", "account"), null);
  assert.equal(await open(token, "wrong", "access"), null);
});
