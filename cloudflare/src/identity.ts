import type { Env, AuthProps } from "./types";

export function identity(env: Env) {
  if (env.AUTH_PROVIDER === "google") {
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.GOOGLE_ALLOWED_EMAIL?.trim()) return null;
    return {
      id: env.GOOGLE_CLIENT_ID,
      secret: env.GOOGLE_CLIENT_SECRET,
      authorization: "https://accounts.google.com/o/oauth2/v2/auth",
      token: "https://oauth2.googleapis.com/token",
      keys: "https://www.googleapis.com/oauth2/v3/certs",
      google: true,
    };
  }
  if (env.AUTH_PROVIDER && env.AUTH_PROVIDER !== "access") return null;
  if (!env.ACCESS_CLIENT_ID || !env.ACCESS_CLIENT_SECRET || !env.ACCESS_AUTHORIZATION_URL ||
      !env.ACCESS_TOKEN_URL || !env.ACCESS_JWKS_URL) return null;
  return {
    id: env.ACCESS_CLIENT_ID, secret: env.ACCESS_CLIENT_SECRET,
    authorization: env.ACCESS_AUTHORIZATION_URL, token: env.ACCESS_TOKEN_URL,
    keys: env.ACCESS_JWKS_URL, google: false,
  };
}

export function acceptsIdentity(env: Env, props?: Partial<AuthProps>) {
  if (!props?.sub) return false;
  if (env.AUTH_PROVIDER === "google") {
    return props.provider === "google" && props.sub.startsWith("google:") &&
      !!props.email && props.email.toLowerCase() === env.GOOGLE_ALLOWED_EMAIL?.trim().toLowerCase();
  }
  return (!env.AUTH_PROVIDER || env.AUTH_PROVIDER === "access") && !props.provider;
}
