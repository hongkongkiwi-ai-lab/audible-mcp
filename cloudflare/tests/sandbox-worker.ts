import { codeRequest } from "../src/code";
import { ensureWasm, handle_mcp_request } from "../src/runtime";

export default {
  async fetch(request, env) {
    ensureWasm();
    const dispatch = async (body) => {
      const msg = JSON.parse(body);
      if (msg.method === "tools/call") {
        if (msg.params.name !== "get_library")
          return JSON.stringify({ result: { content: [{ text: "true" }] } });
        return JSON.stringify({
          result: {
            content: [
              {
                text: JSON.stringify({
                  items: [{ title: msg.params.arguments.profile }],
                }),
              },
            ],
          },
        });
      }
      return handle_mcp_request(body, undefined, undefined, undefined, false);
    };
    return new Response(
      await codeRequest(await request.text(), env, "test", dispatch),
    );
  },
};
