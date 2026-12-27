import test from "node:test";
import assert from "node:assert/strict";
import { readAccounts, saveAccounts, authorizedAccounts } from "../src/account.ts";
import { open, seal } from "../src/seal.ts";

import { storage } from "./storage.mjs";

test("migrate one link without widening old grants or accepting stale edits", async () => {
  const env = storage();
  const key = "audible:v1:alice";
  const auth = JSON.stringify({locale_code:"uk",adp_token:"private-fixture"});
  env.rows.set(key, await seal(auth, "test", key));
  const initial = await readAccounts(env,"alice");
  assert.equal(initial.primary_profile,"uk");
  const edited = structuredClone(initial);
  edited.worker_profiles.push({name:"work", auth: JSON.stringify({locale_code:"us"})});
  edited.primary_profile = "work";
  assert.ok(await saveAccounts(env,"alice",edited));
  assert.equal(await saveAccounts(env,"alice",initial),false);
  assert.equal(env.rows.has(key),false);
  const current = await readAccounts(env,"alice");
  assert.equal(authorizedAccounts(current,true).worker_profiles.length,2);
  assert.equal(authorizedAccounts(current,false).primary_profile,"uk");
  assert.equal(authorizedAccounts(current,false).worker_profiles.length,1);
  assert.equal((await readAccounts(env,"bob")).worker_profiles.length,0);
  const encrypted = env.records.get(key);
  assert.ok(!encrypted.ciphertext.includes("private-fixture"));
  env.records.set("audible:v1:bob",encrypted);
  await assert.rejects(readAccounts(env,"bob"));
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
