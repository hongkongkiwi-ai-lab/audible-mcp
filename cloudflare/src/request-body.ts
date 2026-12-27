export const MAX_MCP_BODY_BYTES = 1024 * 1024;

// Enforce the byte limit before buffering even when Content-Length is absent.
export async function readMcpBody(request: Request): Promise<string | null> {
  if (Number(request.headers.get("content-length")) > MAX_MCP_BODY_BYTES) {
    return null;
  }
  if (!request.body) return "";
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let remaining = MAX_MCP_BODY_BYTES;
  let body = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return body + decoder.decode();
      remaining -= value.byteLength;
      if (remaining < 0) {
        await reader.cancel();
        return null;
      }
      body += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}
