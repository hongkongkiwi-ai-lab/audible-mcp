import { mode } from "./context.ts";
import { acceptsIdentity, identity } from "./identity.ts";
import { bodyLimit } from "hono/body-limit";
import { html } from "hono/html";
import type { Context } from "hono";
import { readAccounts, saveAccounts, marketplace } from "./account";
import { ensureWasm, begin_login, finish_login } from "./runtime";
import { base64UrlEncode, getCookie, open, seal, sha256Base64Url } from "./seal";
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
  oauthReqInfo?: AuthRequest;
  state: string;
  codeVerifier: string;
  exp: number;
}

const app = new Hono<{ Bindings: Env }>();

app.get("/", (c) => {
  const origin = new URL(c.req.url).origin;
  return c.json({
    service: "audible-mcp",
    status: "ok",
    version,
    connect: `${origin}/connect`,
    mcp_endpoint: `${origin}/mcp`,
    oauth_metadata: `${origin}/.well-known/oauth-authorization-server`,
    oauth_callback: `${origin}/callback`,
    identity_provider: c.env.AUTH_PROVIDER ?? "access",
    identity_configured: Boolean(identity(c.env) && c.env.COOKIE_ENCRYPTION_KEY),
    audible_auth_mode: c.env.AUDIBLE_AUTH_JSON ? "shared" : "per-user",
    audible_auth_configured: Boolean(c.env.AUDIBLE_AUTH_JSON),
    purchasing_tools: "disabled",
    mcp_mode: mode(c.env, c.req.url),
  });
});

app.get("/health", (c) => {
  return c.json({
    status: "ok",
    version,
    identity_provider: c.env.AUTH_PROVIDER ?? "access",
    identity_configured: Boolean(identity(c.env) && c.env.COOKIE_ENCRYPTION_KEY),
    audible_auth_mode: c.env.AUDIBLE_AUTH_JSON ? "shared" : "per-user",
    audible_auth_configured: Boolean(c.env.AUDIBLE_AUTH_JSON),
  });
});

type AppContext = Context<{ Bindings: Env }>;
app.get("/connect", (c) => startAccess(c));
app.get("/authorize", async (c) => {
  const request = await c.env.OAUTH_PROVIDER.parseAuthRequest(c.req.raw);
  if (!request.clientId || !(await c.env.OAUTH_PROVIDER.lookupClient(request.clientId))) {
    return c.text("Unknown OAuth client", 400);
  }
  return startAccess(c, request);
});

async function startAccess(c: AppContext, oauthReqInfo?: AuthRequest) {
  const provider = identity(c.env);
  if (!provider || !c.env.COOKIE_ENCRYPTION_KEY) {
    return c.text("Sign-in is awaiting configuration. Please try again later.", 503);
  }

  const state = base64UrlEncode(crypto.getRandomValues(new Uint8Array(24)));
  const codeVerifier = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const codeChallenge = await sha256Base64Url(codeVerifier);

  const encryptedCookie = await seal(
    {
      oauthReqInfo,
      state,
      codeVerifier,
      exp: Date.now() + STATE_TTL_SECONDS * 1000,
    },
    c.env.COOKIE_ENCRYPTION_KEY, "access"
  );

  if (encryptedCookie.length > 3900) return c.text("Authorization request too large", 400);
  const callbackUrl = new URL("/callback", c.req.url).href;
  const authUrl = new URL(provider.authorization);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", provider.id);
  authUrl.searchParams.set("redirect_uri", callbackUrl);
  authUrl.searchParams.set("scope", "openid email profile");
  authUrl.searchParams.set("state", state);
  if (provider.google) authUrl.searchParams.set("nonce", state);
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
}

app.get("/callback", async (c) => {
  const provider = identity(c.env);
  if (!provider || !c.env.COOKIE_ENCRYPTION_KEY) {
    return c.text("Sign-in is awaiting configuration. Please try again later.", 503);
  }

  const url = new URL(c.req.url);
  const error = url.searchParams.get("error");
  if (error) {
    const desc = url.searchParams.get("error_description") ?? error;
    return c.text(`OIDC authentication failed: ${desc}`, 403);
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

  const stored = await open<StoredOAuthState>(rawCookie, c.env.COOKIE_ENCRYPTION_KEY, "access");
  if (!stored || stored.exp <= Date.now() || stored.state !== state) {
    return c.text("Invalid or mismatched OAuth state", 400);
  }

  const callbackUrl = new URL("/callback", c.req.url).href;
  const tokenBody = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: callbackUrl,
    client_id: provider.id,
    client_secret: provider.secret,
    code_verifier: stored.codeVerifier,
  });

  const tokenResp = await fetch(provider.token, {
    method: "POST",
    redirect: "manual",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: tokenBody.toString(),
  });

  if (!tokenResp.ok) {
    return c.text("OIDC code exchange failed", 502);
  }

  const tokenJson = (await tokenResp.json()) as {
    id_token?: string;
    access_token?: string;
  };
  if (!tokenJson.id_token) {
    return c.text("OIDC token response did not include an id_token", 502);
  }

  // Verify OIDC OIDC ID token signature & audience against JWKS
  let payload: Awaited<ReturnType<typeof jwtVerify>>["payload"];
  try {
    const jwks = getCachedJwks(provider.keys);
    ({ payload } = await jwtVerify(tokenJson.id_token, jwks, {
      audience: provider.id,
      ...(provider.google ? {
        issuer: ["https://accounts.google.com", "accounts.google.com"],
        algorithms: ["RS256"], requiredClaims: ["exp", "iat", "sub", "email"],
      } : {}),
    }));
  } catch {
    return c.text("OIDC ID token verification failed", 403);
  }

  const sub = typeof payload.sub === "string" ? payload.sub : "";
  const email = typeof payload.email === "string" ? payload.email : sub;
  const name = typeof payload.name === "string" ? payload.name : email;

  if (!sub) {
    return c.text("Verified OIDC ID token is missing 'sub' claim", 403);
  }

  if (provider.google && (payload.email_verified !== true || payload.nonce !== state)) {
    return c.text("Google identity verification failed", 403);
  }
  const props: AuthProps = provider.google
    ? { provider: "google", sub: "google:" + sub, email, name }
    : { sub, email, name };
  if (!acceptsIdentity(c.env, props)) return c.text("This account is not authorized.", 403);
  return showAccount(c, { props, request: stored.oauthReqInfo, exp: Date.now() + 600_000 });
});

interface AccountSession {
  props: AuthProps;
  request?: AuthRequest;
  exp: number;
  login?: string;
  profile?: string;
  revision?: number;
  nonce?: string;
}

const markets = ["us", "uk", "au", "ca", "de", "fr", "es", "it", "jp", "in", "br"];

function cookie(c: AppContext) {
  return new URL(c.req.url).protocol === "https:" ? STATE_COOKIE_NAME : "audible_mcp_oauth_state";
}

function setSession(c: AppContext, value: string) {
  const secure = cookie(c) === STATE_COOKIE_NAME ? "Secure; " : "";
  c.header("Set-Cookie", `${cookie(c)}=${value}; ${secure}HttpOnly; SameSite=Lax; Path=/; Max-Age=${value ? 600 : 0}`);
}

async function showAccount(c: AppContext, session: AccountSession, notice = "") {
  const { props, request, login } = session;
  const shared = Boolean(c.env.AUDIBLE_AUTH_JSON);
  const accounts = shared ? null : await readAccounts(c.env, props.sub);
  const profiles = accounts?.worker_profiles ?? [];
  const connected = shared || profiles.length > 0;
  session.revision = accounts?.revision;
  const client = request ? await c.env.OAUTH_PROVIDER.lookupClient(request.clientId) : null;
  session.nonce = base64UrlEncode(crypto.getRandomValues(new Uint8Array(24)));
  // The Amazon URL is rendered once. Keep only its PKCE state in the cookie.
  const compact = login ? JSON.stringify({ ...JSON.parse(login), oauth_url: "" }) : undefined;
  const token = await seal({ ...session, login: compact }, c.env.COOKIE_ENCRYPTION_KEY, "account");
  if (token.length > 3900) return c.text("Authorization request too large", 400);
  setSession(c, token);
  c.header("Cache-Control", "no-store");
  // Preserve Origin on form POSTs without sending the OAuth callback query.
  c.header("Referrer-Policy", "strict-origin");
  c.header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'");
  return c.html(html`<!doctype html><html lang="en"><head><meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Connect Audible</title><style>
  body{font:17px/1.5 system-ui;color:#192b36;background:#f5f3ef;margin:0}
  main{max-width:32rem;margin:8vh auto;padding:2rem;background:white;border-radius:16px}
  input,button,select,a{font:inherit;padding:.65rem;border-radius:8px}
  input{width:100%;box-sizing:border-box}button,a{display:inline-block;background:#ffb545;color:#192b36;border:0;font-weight:600;cursor:pointer;margin:.5rem 0}
  p{overflow-wrap:anywhere}small{color:#46606e}button.secondary{background:#eee}
  .profile{border-top:1px solid #ddd;padding:.8rem 0}.profile button{font-size:.9rem;margin-right:.4rem}
  .profile strong{overflow-wrap:anywhere}label{display:block;margin:.6rem 0}code{overflow-wrap:anywhere}
  </style></head><body><main><small>Audible MCP · ${props.email}</small>
  <h1>${login ? "Link " + session.profile : connected ? "Audible connected" : "Connect Audible"}</h1>
  ${notice && html`<p role="status">${notice}</p>`}
  ${request ? html`<p><strong>${client?.clientName || request.clientId}</strong> requests access to all current and future linked profiles, including library, notes and changes to progress and collections. Purchases are disabled.</p>
  <p>Only approve a client you trust. Its redirect address is <strong>${request.redirectUri}</strong>.</p>` : ""}
  <form method="post" action="/connect" autocomplete="off">
  <input type="hidden" name="nonce" value="${session.nonce}">
  ${login ? html`
    <p>1. Sign in on Amazon in a new tab for the ${JSON.parse(login).locale.country_code.toUpperCase()} marketplace. Keep this page open.</p>
    <p><strong>“Page Not Found” is expected after sign-in.</strong> The page may also be blank. The address bar contains the code you need.</p>
    <a href="${JSON.parse(login).oauth_url}" target="_blank" rel="noreferrer noopener">Sign in on Amazon</a>
    <p>2. Copy the entire final Amazon address with <code>/ap/maplanding</code> and <code>openid.oa2.authorization_code</code>. Paste it only here within ten minutes.</p>
    <label>Amazon redirect URL<input name="redirect" type="password" autocomplete="off" required maxlength="16384"></label>
    <button name="action" value="finish">Connect Audible</button>
    <button class="secondary" name="action" value="back" formnovalidate>Back</button>` : html`
    ${connected && request ? html`<button name="action" value="allow">Allow access to all profiles</button>` : ""}
    ${connected && !request ? html`<p>Connect your MCP client to <code>${new URL(c.req.url).origin}/mcp</code> with this same sign-in identity.</p>` : ""}
    ${shared ? "This account is managed by the server owner." : html`
      ${profiles.map(profile => {
        const primary = profile.name === accounts?.primary_profile;
        return html`<div class="profile"><strong>${profile.name}</strong> · ${marketplace(profile).toUpperCase()} ${primary ? "· Default" : ""}<br>
          ${primary ? "" : html`<button name="action" value="primary:${profile.name}">Make default</button>`}
          ${primary && profiles.length > 1 ? html`<small>Choose another default before disconnecting this profile.</small>` :
            html`<button class="secondary" name="action" value="disconnect:${profile.name}">Disconnect ${profile.name}</button>`}
        </div>`;
      })}
      ${connected ? html`<p>Use <code>profile</code> in an MCP tool call to override the default. Disconnect removes the saved credentials. Revoke the device separately in Amazon settings.</p><h2>Add another profile</h2>` : ""}
      </form>
      <form method="post" action="/connect" autocomplete="off">
      <input type="hidden" name="nonce" value="${session.nonce}">
      <p>Choose the marketplace where you bought your books. Device credentials are encrypted for your sign-in identity.</p>
      <label>Marketplace <select name="market">${markets.map(m => html`<option value="${m}">${m.toUpperCase()}</option>`)}</select></label>
      <label>Profile name (optional)<input name="profile" maxlength="32" placeholder="Defaults to marketplace, e.g. uk"></label>
      <small>Use a unique name such as personal-us for another account in the same region.</small><br>
      <button name="action" value="start">Continue</button>`}
    `}
  <button class="secondary" name="action" value="cancel" formnovalidate>Cancel</button>
  </form></main></body></html>`);
}

app.post("/connect", bodyLimit({ maxSize: 65536 }), async (c) => {
  c.header("Cache-Control", "no-store");
  if (c.req.header("Origin") !== new URL(c.req.url).origin ||
      !c.req.header("Content-Type")?.startsWith("application/x-www-form-urlencoded")) {
    return c.text("Invalid form origin", 403);
  }
  const session = await open<AccountSession>(getCookie(c.req.raw, cookie(c)) ?? "", c.env.COOKIE_ENCRYPTION_KEY, "account");
  if (!session || !acceptsIdentity(c.env, session.props) || session.exp <= Date.now()) return c.text("Session expired. Restart sign-in.", 403);
  const form = new URLSearchParams(await c.req.text());
  if (!session.nonce || session.nonce !== form.get("nonce")) return c.text("Restart sign-in in this tab.", 403);
  const action = form.get("action");
  const { props, request } = session;
  if (action === "cancel") {
    setSession(c, "");
    return c.text("Cancelled. You can close this tab.");
  }
  const snapshot = c.env.AUDIBLE_AUTH_JSON ? null : await readAccounts(c.env, props.sub);
  const stale = () => c.text("Your profiles changed in another tab. Restart sign-in.", 409);
  if (snapshot && snapshot.revision !== session.revision) return stale();
  if (action === "allow" && !session.login && request && (!snapshot || snapshot.worker_profiles.length)) {
    const { redirectTo } = await c.env.OAUTH_PROVIDER.completeAuthorization({
      request, userId: props.sub, scope: request.scope, props: { ...props, allProfiles: true }, metadata: { label: props.email },
    });
    setSession(c, "");
    return c.redirect(redirectTo, 303);
  }
  if (!snapshot) return c.text("Server-managed account", 403);
  const profiles = snapshot.worker_profiles;
  if (!session.login && (action?.startsWith("primary:") || action?.startsWith("disconnect:"))) {
    const name = action.slice(action.indexOf(":") + 1);
    if (!profiles.some(p => p.name === name)) return stale();
    if (action.startsWith("primary:")) {
      snapshot.primary_profile = name;
    } else {
      if (profiles.length > 1 && snapshot.primary_profile === name) {
        return c.text("Select another default first.", 400);
      }
      snapshot.worker_profiles = profiles.filter(p => p.name !== name);
      if (!snapshot.worker_profiles.length) snapshot.primary_profile = "";
    }
    if (!await saveAccounts(c.env, props.sub, snapshot)) return stale();
    return showAccount(c, session, action.startsWith("primary:") ? "Default profile updated." : "Profile disconnected.");
  }
  if (action === "back") {
    delete session.login;
    delete session.profile;
    return showAccount(c, session);
  }
  ensureWasm();
  const market = form.get("market") ?? "";
  if (action === "start" && !session.login && markets.includes(market)) {
    const name = form.get("profile")?.trim().toLowerCase() || market;
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) {
      return showAccount(c, session, "Start with a letter or number. Use up to 32 English letters, numbers, hyphens or underscores.");
    }
    if (profiles.some(p => p.name === name)) {
      return showAccount(c, session, "That profile name is taken. Choose another name.");
    }
    session.profile = name;
    session.login = begin_login(market);
    session.exp = Date.now() + 600_000;
    return showAccount(c, session);
  }
  if (action === "finish" && session.login && session.profile) {
    const name = session.profile;
    if (profiles.some(p => p.name === name)) return stale();
    let auth: string;
    try {
      auth = await finish_login(session.login, form.get("redirect") ?? "");
    } catch (error) {
      if (String(error) === "Invalid login response") {
        // Do not rotate the verifier for a mistyped redirect.
        return c.text("Check the marketplace and paste the full Amazon Page Not Found address. Go back to try again.", 400);
      }
      session.login = begin_login(JSON.parse(session.login).locale.country_code);
      return showAccount(c, session, "Amazon could not register the device. Please sign in again using the new link below.");
    }
    profiles.push({name, auth});
    if (!snapshot.primary_profile) snapshot.primary_profile = name;
    if (!await saveAccounts(c.env, props.sub, snapshot)) return stale();
    delete session.login;
    delete session.profile;
    return showAccount(c, session, "Profile linked.");
  }
  return c.text("Invalid action", 400);
});

export const accessHandler = app;
