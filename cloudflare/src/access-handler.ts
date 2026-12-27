import { version } from "../package.json";
import type { AuthRequest } from "@cloudflare/workers-oauth-provider";
import { Hono } from "hono";
import { createRemoteJWKSet, jwtVerify } from "jose";
import type { AuthProps, Env } from "./types";

const STATE_COOKIE_NAME = "__Host-audible_mcp_oauth_state";
const STATE_TTL_SECONDS = 600;

const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function getCachedJwks(jwksUrl: string): ReturnType<typeof createRemoteJWKSet> {
  let cached = jwksCache.get(jwksUrl);
  if (!cached) {
    cached = createRemoteJWKSet(new URL(jwksUrl));
    jwksCache.set(jwksUrl, cached);
  }
  return cached;
}

interface StoredOAuthState {
  oauthReqInfo: AuthRequest;
  state: string;
  codeVerifier: string;
  exp: number;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(str: string): Uint8Array {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function importCookieKey(secret: string): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(secret));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function encryptState(payload: StoredOAuthState, secret: string): Promise<string> {
  const key = await importCookieKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext)
  );
  const combined = new Uint8Array(iv.length + ciphertext.length);
  combined.set(iv, 0);
  combined.set(ciphertext, iv.length);
  return base64UrlEncode(combined);
}

async function decryptState(token: string, secret: string): Promise<StoredOAuthState | null> {
  try {
    const key = await importCookieKey(secret);
    const combined = base64UrlDecode(token);
    if (combined.length < 13) return null;
    const iv = combined.slice(0, 12);
    const ciphertext = combined.slice(12);
    const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    const parsed = JSON.parse(new TextDecoder().decode(decrypted)) as StoredOAuthState;
    if (!parsed.exp || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function getCookie(request: Request, name: string): string | null {
  const cookieHeader = request.headers.get("Cookie");
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return rest.join("=");
  }
  return null;
}

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return base64UrlEncode(new Uint8Array(digest));
}

function isAccessConfigured(env: Env): boolean {
  return Boolean(
    env.ACCESS_CLIENT_ID &&
      env.ACCESS_CLIENT_SECRET &&
      env.ACCESS_AUTHORIZATION_URL &&
      env.ACCESS_TOKEN_URL &&
      env.ACCESS_JWKS_URL &&
      env.COOKIE_ENCRYPTION_KEY
  );
}

const app = new Hono<{ Bindings: Env }>();

app.get("/", (c) => {
  const origin = new URL(c.req.url).origin;
  return c.json({
    service: "audible-mcp",
    status: "ok",
    version,
    mcp_endpoint: `${origin}/mcp`,
    oauth_metadata: `${origin}/.well-known/oauth-authorization-server`,
    oauth_callback: `${origin}/callback`,
    cloudflare_access_oidc_configured: isAccessConfigured(c.env),
    audible_auth_configured: Boolean(c.env.AUDIBLE_AUTH_JSON),
    purchasing_tools: "disabled",
  });
});

app.get("/health", (c) => {
  return c.json({
    status: "ok",
    version,
    cloudflare_access_oidc_configured: isAccessConfigured(c.env),
    audible_auth_configured: Boolean(c.env.AUDIBLE_AUTH_JSON),
  });
});

app.get("/authorize", async (c) => {
  if (!isAccessConfigured(c.env)) {
    return c.text(
      "Cloudflare Access OIDC secrets are not configured yet. Set ACCESS_CLIENT_ID, ACCESS_CLIENT_SECRET, ACCESS_AUTHORIZATION_URL, ACCESS_TOKEN_URL, ACCESS_JWKS_URL, and COOKIE_ENCRYPTION_KEY via `wrangler secret put`.",
      503
    );
  }

  const oauthReqInfo = await c.env.OAUTH_PROVIDER.parseAuthRequest(c.req.raw);
  if (!oauthReqInfo.clientId) {
    return c.text("Invalid OAuth authorization request: missing client_id", 400);
  }

  const state = base64UrlEncode(crypto.getRandomValues(new Uint8Array(24)));
  const codeVerifier = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const codeChallenge = await sha256Base64Url(codeVerifier);

  const encryptedCookie = await encryptState(
    {
      oauthReqInfo,
      state,
      codeVerifier,
      exp: Date.now() + STATE_TTL_SECONDS * 1000,
    },
    c.env.COOKIE_ENCRYPTION_KEY
  );

  const callbackUrl = new URL("/callback", c.req.url).href;
  const authUrl = new URL(c.env.ACCESS_AUTHORIZATION_URL);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", c.env.ACCESS_CLIENT_ID);
  authUrl.searchParams.set("redirect_uri", callbackUrl);
  authUrl.searchParams.set("scope", "openid email profile");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const isHttps = new URL(c.req.url).protocol === "https:";
  const cookieName = isHttps ? STATE_COOKIE_NAME : "audible_mcp_oauth_state";
  const cookieFlags = isHttps
    ? `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${STATE_TTL_SECONDS}`
    : `HttpOnly; SameSite=Lax; Path=/; Max-Age=${STATE_TTL_SECONDS}`;

  return new Response(null, {
    status: 302,
    headers: {
      Location: authUrl.toString(),
      "Set-Cookie": `${cookieName}=${encryptedCookie}; ${cookieFlags}`,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
});

app.get("/callback", async (c) => {
  if (!isAccessConfigured(c.env)) {
    return c.text("Cloudflare Access OIDC secrets are not configured.", 503);
  }

  const url = new URL(c.req.url);
  const error = url.searchParams.get("error");
  if (error) {
    const desc = url.searchParams.get("error_description") ?? error;
    return c.text(`Cloudflare Access authentication failed: ${desc}`, 403);
  }

  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state) {
    return c.text("Missing OAuth code or state parameter", 400);
  }

  const isHttps = url.protocol === "https:";
  const cookieName = isHttps ? STATE_COOKIE_NAME : "audible_mcp_oauth_state";
  const rawCookie = getCookie(c.req.raw, cookieName);
  if (!rawCookie) {
    return c.text("Missing or expired OAuth state cookie", 400);
  }

  const stored = await decryptState(rawCookie, c.env.COOKIE_ENCRYPTION_KEY);
  if (!stored || stored.state !== state) {
    return c.text("Invalid or mismatched OAuth state", 400);
  }

  const callbackUrl = new URL("/callback", c.req.url).href;
  const tokenBody = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: callbackUrl,
    client_id: c.env.ACCESS_CLIENT_ID,
    client_secret: c.env.ACCESS_CLIENT_SECRET,
    code_verifier: stored.codeVerifier,
  });

  const tokenResp = await fetch(c.env.ACCESS_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: tokenBody.toString(),
  });

  if (!tokenResp.ok) {
    const errText = await tokenResp.text();
    return c.text(`Failed to exchange code with Cloudflare Access: ${errText}`, 502);
  }

  const tokenJson = (await tokenResp.json()) as {
    id_token?: string;
    access_token?: string;
  };
  if (!tokenJson.id_token) {
    return c.text("Cloudflare Access token response did not include an id_token", 502);
  }

  // Verify Cloudflare Access OIDC ID token signature & audience against JWKS
  let payload: Awaited<ReturnType<typeof jwtVerify>>["payload"];
  try {
    const jwks = getCachedJwks(c.env.ACCESS_JWKS_URL);
    ({ payload } = await jwtVerify(tokenJson.id_token, jwks, {
      audience: c.env.ACCESS_CLIENT_ID,
    }));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return c.text(`Cloudflare Access ID token verification failed: ${msg}`, 403);
  }

  const sub = typeof payload.sub === "string" ? payload.sub : "";
  const email = typeof payload.email === "string" ? payload.email : sub;
  const name = typeof payload.name === "string" ? payload.name : email;

  if (!sub) {
    return c.text("Verified Cloudflare Access ID token is missing 'sub' claim", 403);
  }

  const props: AuthProps = { sub, email, name };
  const { redirectTo } = await c.env.OAUTH_PROVIDER.completeAuthorization({
    request: stored.oauthReqInfo,
    userId: sub,
    metadata: {
      label: email || sub,
    },
    scope: stored.oauthReqInfo.scope,
    props,
  });

  const clearCookie = isHttps
    ? `${cookieName}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`
    : `${cookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;

  return new Response(null, {
    status: 302,
    headers: {
      Location: redirectTo,
      "Set-Cookie": clearCookie,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
});

export const accessHandler = app;
