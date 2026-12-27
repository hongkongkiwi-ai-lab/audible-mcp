import type { Env } from "./types";
import { open, seal } from "./seal.ts";

export interface Profile {
  name: string;
  auth: string;
  legacy?: boolean;
}
export interface Accounts {
  primary_profile: string;
  worker_profiles: Profile[];
}
export interface Snapshot extends Accounts {
  revision: number;
}

function accountKey(sub: string) {
  if (!sub || sub.length > 255) throw new Error("Invalid identity");
  return "audible:v1:" + encodeURIComponent(sub);
}

export function marketplace(profile: Profile): string {
  return JSON.parse(profile.auth).locale_code || "us";
}

export async function readAccounts(env: Env, sub: string): Promise<Snapshot> {
  const key = accountKey(sub);
  const record = await env.PROFILES.getByName(key).read();
  if (record) {
    const accounts = await open<Accounts>(record.ciphertext, env.COOKIE_ENCRYPTION_KEY, "profiles:" + key);
    if (!accounts) throw new Error("Cannot unlock profiles");
    return { ...accounts, revision: record.revision };
  }
  // Read old single-account records in place until the first edit.
  const value = await env.OAUTH_KV.get(key);
  if (!value) return { primary_profile: "", worker_profiles: [], revision: 0 };
  const auth = await open<string>(value, env.COOKIE_ENCRYPTION_KEY, key);
  if (!auth) throw new Error("Cannot unlock account");
  const name = marketplace({ name: "", auth });
  return { primary_profile: name, worker_profiles: [{ name, auth, legacy: true }], revision: 0 };
}

export async function saveAccounts(env: Env, sub: string, snapshot: Snapshot) {
  const key = accountKey(sub);
  const { revision, ...accounts } = snapshot;
  const ciphertext = await seal(accounts, env.COOKIE_ENCRYPTION_KEY, "profiles:" + key);
  if (!await env.PROFILES.getByName(key).replace(revision, ciphertext)) return false;
  // Keep an encrypted empty snapshot after disconnect so stale legacy data cannot reappear.
  if (revision === 0) await env.OAUTH_KV.delete(key);
  return true;
}

export function authorizedAccounts(snapshot: Snapshot, allProfiles: boolean): Accounts | null {
  // A grant issued before multi-profile consent can only use the original link.
  const profiles = snapshot.worker_profiles.filter(p => allProfiles || p.legacy);
  if (!profiles.length) return null;
  return { primary_profile: allProfiles ? snapshot.primary_profile : profiles[0].name, worker_profiles: profiles };
}
