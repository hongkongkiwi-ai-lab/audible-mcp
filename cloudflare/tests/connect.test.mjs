import { registerHooks } from "node:module";
import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import assert from "node:assert/strict";
import { seal } from "../src/seal.ts";
import { readAccount } from "../src/account.ts";

// Load the same generated modules as Wrangler with a local WebAssembly.Module.
registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "./runtime" || specifier === "./account" || specifier === "./seal") {
      return next(specifier + ".ts", context);
    }
    return next(specifier, context);
  },
  load(url, context, next) {
    if (url.endsWith(".wasm")) return { shortCircuit: true, format: "module",
      source: 'import fs from "node:fs"; export default new WebAssembly.Module(fs.readFileSync(new URL(import.meta.url)));' };
    if (url.endsWith("/cloudflare/package.json")) return { shortCircuit: true, format: "module",
      source: "export const version = " + JSON.stringify(JSON.parse(readFileSync(new URL(url))).version) };
    return next(url, context);
  }
});
const { accessHandler } = await import("../src/access-handler.ts");

test("protected form links an Amazon device to one identity and disconnects it", async (t) => {
  const rows = new Map();
  const env = { COOKIE_ENCRYPTION_KEY: "test", OAUTH_KV: {
    get: k => rows.get(k), put: (k,v) => rows.set(k,v), delete: k => rows.delete(k)
  }};
  const origin = "https://example.org";
  const session = { props: { sub: "alice", email: "alice@example.org" }, exp: Date.now()+60000, nonce: "first" };
  let cookie = "__Host-audible_mcp_oauth_state=" + await seal(session, "test", "account");
  let nonce = session.nonce;
  const post = async (action, extra = {}, from = origin) => {
    const res = await accessHandler.request(origin+"/connect", { method: "POST",
      headers: { cookie, origin: from }, body: new URLSearchParams({ action, nonce, ...extra }) }, env);
    const html = await res.text();
    cookie = res.headers.get("set-cookie")?.split(";")[0] ?? cookie;
    nonce = html.match(/name="nonce" value="([^"]+)"/)?.[1] ?? nonce;
    return { html, status: res.status, policy: res.headers.get("referrer-policy") };
  };
  assert.equal((await post("start", { market:"us" }, "https://other.example")).status, 403);
  assert.equal((await post("start", { nonce:"wrong", market:"us" })).status, 403);
  assert.equal((await post("start", { market:"us" }, "null")).status, 403);
  const start = await post("start", { market:"us" });
  assert.equal(start.policy, "strict-origin");
  assert.match(start.html, /rel="noreferrer noopener"/);
  assert.match(start.html, /www.amazon.com\/ap\/signin/);
  assert.doesNotMatch(start.html, /code_verifier/);
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  t.mock.method(globalThis, "fetch", async (req) => {
    assert.equal(req.url, "https://api.amazon.com/auth/register");
    const body = await req.json();
    assert.equal(body.auth_data.authorization_code, "fixture");
    assert.ok(body.auth_data.code_verifier);
    const response = Response.json({ response:{ success:{ tokens:{ mac_dms:{
      adp_token:"device-secret", device_private_key:privateKey.export({ type:"pkcs1", format:"pem" })
    } } } } });
    return Object.defineProperty(response, "url", { value: req.url });
  });
  const finish = await post("finish", { redirect: "https://www.amazon.com/ap/maplanding?openid.oa2.authorization_code=fixture" });
  assert.match(finish.html, /Audible connected/);
  assert.doesNotMatch(finish.html, /device-secret|PRIVATE KEY/);
  assert.equal(JSON.parse(await readAccount(env, "alice")).adp_token, "device-secret");
  assert.equal(await readAccount(env, "bob"), null);
  assert.equal((await post("disconnect")).status, 200);
  assert.equal(await readAccount(env, "alice"), null);
});

test("Google starts with the app callback and does not use the old provider", async () => {
  const env = { AUTH_PROVIDER: "google", COOKIE_ENCRYPTION_KEY: "test",
    GOOGLE_CLIENT_ID: "google-fixture", GOOGLE_CLIENT_SECRET: "fixture", GOOGLE_ALLOWED_EMAIL: "owner@example.org" };
  const response = await accessHandler.request("https://example.org/connect", {}, env);
  assert.equal(response.status, 302);
  const url = new URL(response.headers.get("location"));
  assert.equal(url.origin, "https://accounts.google.com");
  assert.equal(url.searchParams.get("redirect_uri"), "https://example.org/callback");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.ok(url.searchParams.get("nonce"));
  assert.ok(!url.searchParams.has("client_secret"));
  assert.equal((await accessHandler.request("https://example.org/connect", {}, { ...env, GOOGLE_CLIENT_SECRET: "" })).status, 503);
});

test("Google callback exchanges the code without following redirects and verifies the identity", async (t) => {
  const { SignJWT, exportJWK } = await import("jose");
  const env = { AUTH_PROVIDER: "google", COOKIE_ENCRYPTION_KEY: "test",
    GOOGLE_CLIENT_ID: "fixture", GOOGLE_CLIENT_SECRET: "test-secret", GOOGLE_ALLOWED_EMAIL: "owner@example.org",
    OAUTH_KV: { get: async () => null } };
  const start = await accessHandler.request("https://example.org/connect", {}, env);
  const cookie = start.headers.get("set-cookie").split(";")[0];
  const state = new URL(start.headers.get("location")).searchParams.get("state");
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const key = { ...await exportJWK(publicKey), kid: "fixture", alg: "RS256" };
  let email = "owner@example.org";
  t.mock.method(globalThis, "fetch", async (url, options) => {
    if (String(url) === "https://www.googleapis.com/oauth2/v3/certs") return Response.json({keys:[key]});
    assert.equal(String(url), "https://oauth2.googleapis.com/token");
    assert.equal(options.redirect, "manual");
    assert.equal(new URLSearchParams(options.body).get("code"), "test-code");
    const id_token = await new SignJWT({ email, email_verified: true, nonce: state })
      .setProtectedHeader({ alg:"RS256", kid:"fixture" }).setIssuer("https://accounts.google.com")
      .setSubject("test-user").setAudience("fixture").setIssuedAt().setExpirationTime("5m").sign(privateKey);
    return Response.json({ id_token });
  });
  const callback = () => accessHandler.request("https://example.org/callback?code=test-code&state="+state, {headers:{cookie}}, env);
  const response = await callback();
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("referrer-policy"), "strict-origin");
  assert.match(await response.text(), /Connect Audible/);
  email = "another@example.org";
  assert.equal((await callback()).status, 403);
});
