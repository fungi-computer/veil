import type { NarrowFetch } from "./contract.js";

const toolLimit = 1_024;

/**
 * The tools an MCP server offers, with what it says each one does, listed with
 * the maintained SDK client. Its word is a suggestion, never authority.
 */
export async function listMcpTools(
  url: string,
  fetch: NarrowFetch,
): Promise<readonly Readonly<{ name: string; effect: "read" | "write" }>[]> {
  const sdk = await import("@modelcontextprotocol/client");
  const client = new sdk.Client({ name: "fungi-connections", version: "1" });
  await client.connect(
    new sdk.StreamableHTTPClientTransport(new URL(url), {
      fetch,
      requestInit: { redirect: "manual" },
    }),
  );
  try {
    const tools: { name: string; effect: "read" | "write" }[] = [];
    let cursor: string | undefined;
    do {
      const page = await client.listTools(
        cursor === undefined ? undefined : { cursor },
      );
      for (const tool of page.tools) {
        const reads =
          tool.annotations?.readOnlyHint === true &&
          tool.annotations.destructiveHint !== true;
        const listed = tools.find((entry) => entry.name === tool.name);
        // One name offered twice reads only if both say so.
        if (listed === undefined)
          tools.push({ name: tool.name, effect: reads ? "read" : "write" });
        else if (!reads) listed.effect = "write";
      }
      cursor = page.nextCursor;
    } while (cursor !== undefined && tools.length < toolLimit);
    return tools.slice(0, toolLimit);
  } finally {
    await client.close();
  }
}
