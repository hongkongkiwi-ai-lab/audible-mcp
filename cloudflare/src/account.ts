import type { Env } from "./types";
import { open, seal } from "./seal.ts";

function accountKey(sub: string) {
  if (!sub || sub.length > 255) throw new Error("Invalid Access identity");
  return "audible:v1:" + encodeURIComponent(sub);
}

export async function readAccount(env: Env, sub: string) {
  const key = accountKey(sub);
  const value = await env.OAUTH_KV.get(key);
  if (!value) return null;
  const auth = await open<string>(value, env.COOKIE_ENCRYPTION_KEY, key);
  if (!auth) throw new Error("Cannot unlock account");
  return auth;
}

export async function saveAccount(env: Env, sub: string, auth: string | null) {
  const key = accountKey(sub);
  if (auth === null) return env.OAUTH_KV.delete(key);
  await env.OAUTH_KV.put(key, await seal(auth, env.COOKIE_ENCRYPTION_KEY, key));
}
