import { codeRequest } from "./code";
import { mode } from "./context";
import { sha256Base64Url } from "./seal";
export { ProfileStore } from "./profile-store";
import { acceptsIdentity } from "./identity.ts";
import { MAX_MCP_BODY_BYTES, readMcpBody } from "./request-body";
import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { accessHandler } from "./access-handler";
import type { Env } from "./types";
import { ensureWasm, handle_mcp_request, server_version } from "./runtime";
import { authorizedAccounts, readAccounts } from "./account";
import type { AuthProps } from "./types";

const mcpApiHandler = {
  async fetch(request: Request, rawEnv: unknown, ctx: ExecutionContext): Promise<Response> {
    const env = rawEnv as Env;
    if (request.method === "DELETE") {
      return new Response(null, { status: 204 });
    }
    if (request.method === "GET") {
      return Response.json(
        {
          error:
            "This stateless Streamable HTTP MCP server only accepts POST /mcp requests.",
        },
        { status: 405, headers: { Allow: "POST, DELETE" } },
      );
    }
    if (request.method !== "POST") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { Allow: "POST, DELETE" },
      });
    }

    const body = await readMcpBody(request);
    if (body === null) {
      return Response.json(
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32600,
            message: `Request body exceeds maximum size (${MAX_MCP_BODY_BYTES} bytes)`,
          },
        },
        { status: 413 },
      );
    }

    ensureWasm();

    const selected = mode(env, request.url);

    try {
      const sub = (ctx.props as Partial<AuthProps>)?.sub;
      if (!sub || !acceptsIdentity(env, ctx.props as Partial<AuthProps>)) return new Response("Missing identity", { status: 403 });
      const account = env.AUDIBLE_AUTH_JSON ? null : authorizedAccounts(
        await readAccounts(env, sub), (ctx.props as AuthProps).allProfiles === true,
      );
      if (!account && !env.AUDIBLE_AUTH_JSON) {
        return Response.json({ error: "Link Audible at /connect and authorize your MCP client again." },
          { status: 403, headers: { "Cache-Control": "no-store" } });
      }
      const auth = account ? JSON.stringify(account) : env.AUDIBLE_AUTH_JSON;
      const dispatch = (input: string) => handle_mcp_request(
        input, auth,
        account ? undefined : env.AUDIBLE_AUTH_PASSWORD,
        account ? undefined : env.AUDIBLE_LOCALE,
        selected === "lazy",
      );
      const responseJson = selected === "code"
        ? await codeRequest(body, env, await sha256Base64Url(JSON.stringify([sub, auth, env.AUDIBLE_LOCALE])), dispatch)
        : await dispatch(body);

      if (responseJson === undefined || responseJson === null) {
        return new Response(null, { status: 202 });
      }

      return new Response(responseJson, {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "X-Audible-MCP-Version": server_version(),
        },
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const isParseOrInvalid = message.startsWith("Invalid JSON-RPC");
      return Response.json(
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: isParseOrInvalid ? -32700 : -32603,
            message: isParseOrInvalid ? "Invalid JSON-RPC" : "Unable to process MCP request",
          },
        },
        { status: isParseOrInvalid ? 400 : 500 },
      );
    }
  },
};

export default new OAuthProvider({
  apiRoute: "/mcp",
  apiHandler: mcpApiHandler,
  defaultHandler: accessHandler as unknown as ExportedHandler,
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  clientRegistrationEndpoint: "/register",
});
