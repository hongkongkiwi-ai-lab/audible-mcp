import { open, seal } from "./seal.ts";
import type { Env } from "./types";

export function mode(env: Partial<Env>, url: string) {
  const requested = new URL(url).searchParams.get("mode");
  if (requested === "standard" || requested === "lazy" || requested === "code")
    return requested;
  const configured = env.AUDIBLE_MCP_MODE;
  if (
    configured === "standard" ||
    configured === "code" ||
    configured === "lazy"
  )
    return configured;
  return env.AUDIBLE_MCP_LAZY === undefined
    ? "code"
    : /^(1|true|yes)$/i.test(env.AUDIBLE_MCP_LAZY)
      ? "lazy"
      : "standard";
}

const cursor = { type: "integer", minimum: 0 };
export const tools = [
  {
    name: "search",
    description:
      "Find Audible reads by keyword or exact name. Returns ranked signatures (? optional), five per page.",
    inputSchema: {
      type: "object",
      properties: { query: { type: "string" }, cursor },
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: "execute",
    description:
      "Async JS body. Use return, await audible.list_profiles(), audible.get_library({profile:'uk'}), etc. Filter, aggregate and select fields here. 12 reads, no network. Pass ref to reuse previous or omit code to page it with cursor. save retains results for 5 min.",
    inputSchema: {
      type: "object",
      properties: {
        code: { type: "string" },
        ref: { type: "string" },
        cursor,
        save: { type: "boolean" },
        maxTokens: { type: "integer", minimum: 256, maximum: 8192 },
      },
    },
    annotations: { readOnlyHint: true },
  },
];

// Approval is explicit even if a future tool happens to carry readOnlyHint.
const allowed = new Set(
  `list_profiles get_library get_book_details get_book_annotations
get_book_chapters get_series_books get_series_progress get_last_positions
get_all_whispersync_positions get_whispersync_position get_wishlist get_listening_history
get_listening_stats get_collection_items list_collections search_catalog search_annotations
get_catalog_product get_bestsellers get_new_releases get_similar_books get_recommendations
get_categories get_product_reviews get_podcast_episodes get_badges get_credits get_membership_info
get_orders`.split(/\s+/),
);

type Field = { type?: string | string[]; items?: Field };
export interface Tool {
  name: string;
  description: string;
  annotations?: { readOnlyHint?: boolean };
  inputSchema: { properties?: Record<string, Field>; required?: string[] };
}
export function catalog(all: Tool[]) {
  return all.filter(
    (t) => allowed.has(t.name) && t.annotations?.readOnlyHint === true,
  );
}

function fieldType(field: Field): string {
  if (field.items) return fieldType(field.items) + "[]";
  return (
    [field.type]
      .flat()
      .filter((t) => t && t !== "null")
      .join("|") || "unknown"
  );
}

function offset(value = 0) {
  if (!Number.isSafeInteger(value) || value < 0) throw Error("Invalid cursor");
  return value;
}
export function search(all: Tool[], query = "", cursor = 0) {
  const start = offset(cursor);
  if (typeof query !== "string" || query.length > 200)
    throw Error("Invalid query");
  const words = query
    .toLowerCase()
    .replace(/unfinished/g, "library status")
    .split(/[\s_]+/)
    .filter(Boolean);
  const ranked = all
    .map((t) => {
      const haystack = (
        t.description +
        " " +
        Object.keys(t.inputSchema.properties ?? {}).join(" ")
      ).toLowerCase();
      const score = words.reduce(
        (n, w) => n + (t.name.includes(w) ? 4 : haystack.includes(w) ? 1 : 0),
        0,
      );
      return { t, score: t.name === query ? 1000 : score };
    })
    .filter((x) => !words.length || x.score > 0)
    .sort((a, b) => b.score - a.score || a.t.name.localeCompare(b.t.name));
  return {
    matches: ranked.slice(start, start + 5).map(({ t }) => {
      const fields = Object.entries(t.inputSchema.properties ?? {}).map(
        ([k, v]) =>
          k +
          (t.inputSchema.required?.includes(k) ? "" : "?") +
          ":" +
          fieldType(v),
      );
      return {
        signature:
          t.name +
          "(" +
          (fields.length ? "{" + fields.join(",") + "}" : "") +
          ")",
        description:
          t.description +
          (t.name === "get_library"
            ? " Returns items, total_matching. With profiles, returns libraries (one page per profile). status: in_progress, finished, unstarted."
            : ""),
      };
    }),
    cursor: start + 5 < ranked.length ? start + 5 : undefined,
  };
}

export interface Args {
  ref?: string;
  save?: boolean;
  cursor?: number;
  maxTokens?: number;
  code?: string;
}
const bytes = (v: unknown) =>
  new TextEncoder().encode(JSON.stringify(v)).length;
export async function execute(
  env: Env,
  scope: string,
  args: Args,
  run: (code: string, previous: unknown) => Promise<unknown>,
) {
  const budget = args.maxTokens ?? 4096;
  const start = offset(args.cursor);
  if (!Number.isInteger(budget) || budget < 256 || budget > 8192)
    throw Error("Invalid maxTokens");
  let value: unknown;
  let ref = args.ref;
  if (ref !== undefined) {
    if (typeof ref !== "string" || !/^[a-f0-9-]{36}$/.test(ref))
      throw Error("Invalid ref");
    const ciphertext = await env.OAUTH_KV.get("result:" + ref);
    const record =
      ciphertext &&
      (await open<{ expires: number; value: unknown }>(
        ciphertext,
        env.COOKIE_ENCRYPTION_KEY,
        scope + ref,
      ));
    if (!record || record.expires <= Date.now())
      throw Error("Unknown or expired ref");
    value = record.value;
  }
  if (args.code !== undefined) {
    if (
      typeof args.code !== "string" ||
      !args.code.trim() ||
      args.code.length > 16384
    )
      throw Error("Invalid code");
    value = await run(args.code, value);
    ref = undefined;
  } else if (!ref) throw Error("Provide code or ref");
  // UTF-8 bytes upper-bound byte-level BPE tokens, including non-English text.
  if (bytes(value) > 524288) throw Error("Select fewer fields or rows");
  if (!ref && (args.save || bytes({ data: value }) > budget || start)) {
    ref = crypto.randomUUID();
    const encrypted = await seal(
      { value, expires: Date.now() + 300000 },
      env.COOKIE_ENCRYPTION_KEY,
      scope + ref,
    );
    await env.OAUTH_KV.put("result:" + ref, encrypted, { expirationTtl: 300 });
  }
  if (!start && bytes({ data: value, ref }) <= budget)
    return { data: value, ref };
  if (!Array.isArray(value))
    return {
      ref,
      hint: "Use code to select fields from previous or return an array to page",
    };
  const data = [];
  let size = bytes({ data: [], ref, cursor: value.length });
  for (const row of value.slice(start)) {
    size += bytes(row) + 1;
    if (size > budget) break;
    data.push(row);
  }
  if (!data.length && start < value.length)
    return {
      ref,
      hint: "Select fewer fields from previous or increase maxTokens",
    };
  return {
    data,
    ref,
    cursor:
      start + data.length < value.length ? start + data.length : undefined,
  };
}
