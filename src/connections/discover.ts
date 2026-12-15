import type { NarrowFetch } from "./contract.js";

const toolLimit = 1_024;

/** The tools and conservative effects an MCP server offers, listed with the maintained SDK client. */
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
      tools.push(
        ...page.tools.map((tool) => ({
          name: tool.name,
          effect:
            tool.annotations?.readOnlyHint === true &&
            tool.annotations.destructiveHint !== true
              ? ("read" as const)
              : ("write" as const),
        })),
      );
      cursor = page.nextCursor;
    } while (cursor !== undefined && tools.length < toolLimit);
    return tools.slice(0, toolLimit);
  } finally {
    await client.close();
  }
}
