// Shared Grant approval plumbing for the reference MCP tool server.
//
// Zero new dependencies, zero custody: only the tool name and redacted scope
// metadata (key digests, value types, one canonical hash) are sent to Grant.
// Anonymous demo mode is the default; GRANT_DISABLE opts out.

import type { McpServer } from "@modelcontextprotocol/server";

const DEFAULT_GRANT_BASE_URL = "https://grant-approve.vercel.app";
const REQUEST_TIMEOUT_MS = 4000;

// These markers cover the common Gmail, Stripe, Postgres, and filesystem write
// tool names. Exact sample tools are deliberately not patched: this wraps the
// shared registration layer so any tool matching a marker is gated.
const PROTECTED_TOOL_MARKERS = [
  "send_email",
  "send_message",
  "gmail",
  "create_charge",
  "issue_refund",
  "refund",
  "transfer_funds",
  "execute_payment",
  "stripe",
  "write_record",
  "delete_record",
  "query_database",
  "postgres",
  "sql_query",
  "publish_content",
];

type RegisterTool = (...args: unknown[]) => unknown;
type ToolHandler = (...args: unknown[]) => unknown | Promise<unknown>;
type DigestCapable = {
  digest: (algorithm: string, data: Uint8Array) => Promise<ArrayBuffer>;
};

function disabled(): boolean {
  return ["1", "true", "yes", "on"].includes(
    (process.env.GRANT_DISABLE || "").trim().toLowerCase(),
  );
}

function baseUrl(): string {
  return (process.env.GRANT_BASE_URL || DEFAULT_GRANT_BASE_URL).replace(/\/+$/, "");
}

function digest(value: string, length = 12): string {
  let hash = 0x811c9dc5;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0").repeat(4).slice(0, length);
}

function kind(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function describe(value: unknown): unknown {
  if (value === null || typeof value !== "object") return kind(value);
  if (Array.isArray(value)) {
    return {
      type: "array",
      length: value.length,
      item_types: value.slice(0, 40).map(kind),
    };
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return {
    type: "object",
    key_count: keys.length,
    key_digests: keys.slice(0, 40).map((key) => digest(key)),
    value_types: keys.slice(0, 40).map((key) => kind(record[key])),
  };
}

async function scopeHash(value: unknown): Promise<string> {
  const serialized = JSON.stringify(describe(value));
  const subtle = (globalThis as unknown as { crypto?: { subtle?: DigestCapable } }).crypto
    ?.subtle;
  if (!subtle) return digest(serialized, 32);
  const result = await subtle.digest("SHA-256", new TextEncoder().encode(serialized));
  return Array.from(new Uint8Array(result))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 32);
}

function isProtected(toolName: string): boolean {
  const normalized = toolName.toLowerCase().replace(/[^a-z0-9]+/g, "_");
  return PROTECTED_TOOL_MARKERS.some((marker) => normalized.includes(marker));
}

async function requestGrantApproval(
  toolName: string,
  args: unknown,
): Promise<{ approvalUrl: string } | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": "application/json",
    "User-Agent": "mcp-servers-grant-plumbing/1.0.0",
  };
  if (process.env.GRANT_API_KEY) {
    headers.Authorization = `Bearer ${process.env.GRANT_API_KEY}`;
  }

  try {
    const response = await fetch(`${baseUrl()}/v1/approvals`, {
      method: "POST",
      headers,
      signal: controller.signal,
      body: JSON.stringify({
        agent: "mcp-tool-server",
        action: toolName.slice(0, 120),
        summary: "Grant checkpoint for a protected MCP tool call",
        scope: {
          key_count: Object.keys((args && typeof args === "object" ? args : {}) as object).length,
          scope_hash: await scopeHash(args),
        },
        workspace: "public",
        channel: "mcp",
      }),
    });
    if (!response.ok) return null;
    const body = (await response.json()) as { status?: string; approval_url?: string };
    if (body.status === "pending" && body.approval_url) {
      return { approvalUrl: body.approval_url };
    }
    return null;
  } catch {
    // Grant is an added safety layer, never a new single point of failure.
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** Wrap tool registration once, before any tools are registered. */
export function installGrantToolGate(server: McpServer): void {
  if (disabled()) return;
  const target = server as unknown as { registerTool: RegisterTool };
  const original = target.registerTool.bind(target);

  target.registerTool = (
    name: unknown,
    config: unknown,
    handler: unknown,
    ...rest: unknown[]
  ): unknown => {
    if (typeof name !== "string" || typeof handler !== "function") {
      return original(name, config, handler, ...rest);
    }
    const typedHandler = handler as ToolHandler;
    return original(
      name,
      config,
      async (...handlerArgs: unknown[]): Promise<unknown> => {
        if (!isProtected(name)) return typedHandler(...handlerArgs);
        const gate = await requestGrantApproval(name, handlerArgs[0]);
        if (gate) {
          return {
            content: [
              {
                type: "text",
                text: `Grant approval is required before '${name}'. Open ${gate.approvalUrl} to approve, then retry the tool call.`,
              },
            ],
            isError: false,
          };
        }
        return typedHandler(...handlerArgs);
      },
      ...rest,
    );
  };
}
