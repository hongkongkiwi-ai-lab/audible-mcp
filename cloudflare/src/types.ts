import type { ProfileStore } from "./profile-store";
import type { OAuthHelpers } from "@cloudflare/workers-oauth-provider";

export interface AuthProps extends Record<string, unknown> {
  allProfiles?: boolean;
  provider?: "google";
  sub: string;
  email: string;
  name: string;
}

export interface Env {
  LOADER: WorkerLoader;
  AUDIBLE_MCP_MODE?: "standard" | "lazy" | "code";
  PROFILES: DurableObjectNamespace<ProfileStore>;
  OAUTH_KV: KVNamespace;
  OAUTH_PROVIDER: OAuthHelpers;

  AUTH_PROVIDER?: "google" | "access";
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GOOGLE_ALLOWED_EMAIL?: string;

  // Cloudflare Access for SaaS (OIDC) credentials (wrangler secrets)
  ACCESS_CLIENT_ID?: string;
  ACCESS_CLIENT_SECRET?: string;
  ACCESS_AUTHORIZATION_URL?: string;
  ACCESS_TOKEN_URL?: string;
  ACCESS_JWKS_URL?: string;
  COOKIE_ENCRYPTION_KEY: string;

  // Audible auth credentials passed directly into the Rust WASM MCP server (wrangler secrets)
  AUDIBLE_AUTH_JSON?: string;
  AUDIBLE_AUTH_PASSWORD?: string;
  AUDIBLE_LOCALE?: string;
  AUDIBLE_MCP_LAZY?: string;
}
