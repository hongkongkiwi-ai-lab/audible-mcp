import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { accessHandler } from "./access-handler";
import type { Env } from "./types";
import {
  initSync,
  handle_mcp_request,
  server_version,
} from "../wasm/audible_mcp_wasm.js";
import wasmModule from "../wasm/audible_mcp_wasm_bg.wasm";

let wasmInitialized = false;

function ensureWasm(): void {
  if (!wasmInitialized) {
    initSync({ module: wasmModule });
    wasmInitialized = true;
  }
}

const mcpApiHandler = {
  async fetch(request: Request, rawEnv: unknown): Promise<Response> {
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

    ensureWasm();

    const body = await request.text();
    const lazy =
      env.AUDIBLE_MCP_LAZY === "1" ||
      env.AUDIBLE_MCP_LAZY?.toLowerCase() === "true";

    try {
      const responseJson = await handle_mcp_request(
        body,
        env.AUDIBLE_AUTH_JSON,
        env.AUDIBLE_AUTH_PASSWORD,
        env.AUDIBLE_LOCALE,
        lazy,
      );

      if (responseJson === undefined || responseJson === null) {
        return new Response(null, { status: 202 });
      }

      return new Response(responseJson, {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "X-Audible-MCP-Version": server_version(),
        },
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return Response.json(
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32603,
            message,
          },
        },
        { status: 400 },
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
