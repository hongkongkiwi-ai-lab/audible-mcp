import {
  initSync,
  handle_mcp_request,
  server_version,
} from "../wasm/audible_mcp_wasm.js";
import wasmModule from "../wasm/audible_mcp_wasm_bg.wasm";

let wasmInitialized = false;

export function ensureWasm(): void {
  if (!wasmInitialized) {
    initSync({ module: wasmModule });
    wasmInitialized = true;
  }
}
export { handle_mcp_request, server_version, begin_login, finish_login } from "../wasm/audible_mcp_wasm.js";
