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

test("Google mode rejects legacy identities and never falls back to Access", async () => {
  const { identity, acceptsIdentity } = await import("../src/identity.ts");
  const env = { AUTH_PROVIDER: "google", GOOGLE_ALLOWED_EMAIL: "owner@example.org",
    ACCESS_CLIENT_ID: "old", ACCESS_CLIENT_SECRET: "old", ACCESS_AUTHORIZATION_URL: "old",
    ACCESS_TOKEN_URL: "old", ACCESS_JWKS_URL: "old" };
  assert.equal(identity(env), null);
  const props = { sub: "google:123", email: "owner@example.org" };
  assert.equal(acceptsIdentity(env, props), false);
  assert.equal(acceptsIdentity(env, { ...props, provider:"google" }), true);
  assert.equal(acceptsIdentity(env, { ...props, provider:"google", email:"other@example.org" }), false);
  assert.equal(identity({ ...env, GOOGLE_CLIENT_ID:"new", GOOGLE_CLIENT_SECRET:"fixture" }).token, "https://oauth2.googleapis.com/token");
});
