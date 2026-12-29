import { DatabaseSync } from "node:sqlite";
import * as Effect from "effect/Effect";
import { normalizeOpenApi } from "@fungi.computer/forage/openapi";
import { fromNodeSqlite } from "@fungi.computer/watchdog/node-sqlite";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import {
  ConnectionsError,
  createConnections,
  type CustodyAdapter,
} from "../src/connections/index.js";

const url = "https://mcp.example.com/mcp";
const message = z.object({
  id: z.union([z.string(), z.number()]).optional(),
  method: z.string(),
  params: z.object({ name: z.string().optional() }).optional(),
});
const tool = (name: string, annotations?: Record<string, boolean>) => ({
  name,
  inputSchema: { type: "object" },
  ...(annotations && { annotations }),
});

/** A tiny MCP server and API; `calls` is what reached the provider. */
function harness(
  listing = () => [
    tool("search", { readOnlyHint: true }),
    tool("add"),
    tool("erase", { readOnlyHint: true, destructiveHint: true }),
  ],
  called: (request: Request) => Response | null = () => null,
  shared: Readonly<{
    database?: DatabaseSync;
    agentWrites?: "refused" | undefined;
  }> = {},
) {
  const calls: string[] = [];
  const bodies: string[] = [];
  const database = shared.database ?? new DatabaseSync(":memory:");
  const answer = async (request: Request): Promise<Response> => {
    if (request.method !== "POST" || !request.url.startsWith(url)) {
      if (request.url.startsWith(url))
        return new Response(null, { status: 405 });
      calls.push(`${request.method} ${new URL(request.url).pathname}`);
      return Response.json({});
    }
    const body = await request.text();
    bodies.push(body);
    const sent = message.parse(JSON.parse(body));
    if (sent.id === undefined) return new Response(null, { status: 202 });
    if (sent.method === "tools/call") {
      calls.push(sent.params?.name ?? "");
      const answered = called(request);
      if (answered !== null) return answered;
    }
    const result =
      sent.method === "initialize"
        ? {
            protocolVersion: "2025-06-18",
            capabilities: { tools: {} },
            serverInfo: { name: "notes", version: "1" },
          }
        : sent.method === "tools/list"
          ? { tools: listing() }
          : { content: [] };
    return Response.json({ jsonrpc: "2.0", id: sent.id, result });
  };
  const custody: CustodyAdapter = {
    put: () => Effect.succeed("locator"),
    inject: (_address, _locator, request) =>
      Effect.promise(() => answer(request)),
    remove: () => Effect.succeed("deleted" as const),
  };
  let tick = 0;
  const connections = createConnections({
    ownerId: "owner-1",
    store: fromNodeSqlite(database),
    agentWrites: shared.agentWrites,
    custody,
    authorize: () => true,
    clock: () => 1_000,
    ids: () => `id-${String((tick += 1))}`,
  });
  const run = <A>(effect: Effect.Effect<A, ConnectionsError>) =>
    Effect.runPromise(effect);
  return { connections, run, calls, bodies, database };
}
const subject = { kind: "agent", id: "agent-1" } as const;
const readGrant = (id: string) => ({
  target: { kind: "connection", id } as const,
  subject,
  capability: "connector.call" as const,
  tools: { effect: "read" } as const,
});
const code = (promise: Promise<unknown>) =>
  promise.then(
    () => "ok",
    (error: unknown) =>
      error instanceof ConnectionsError ? error.code : "other",
  );

/** A connected server held by one Agent for reading. */
async function reader(h: ReturnType<typeof harness>) {
  const { connectionId } = await h.run(
    h.connections.begin("owner", {
      requestId: "req-1",
      name: "notes",
      surface: { kind: "mcp", url },
      credential: { kind: "static", placement: "bearer" },
      secret: "proof-token",
    }),
  );
  const { grantVersion } = await h.run(
    h.connections.grant("owner", readGrant(connectionId)),
  );
  const send = h.connections.egress(subject, { connectionId, grantVersion });
  const call = (name: string, signal?: AbortSignal) =>
    send(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name },
      }),
      redirect: "manual",
      ...(signal && { signal }),
    });
  const confirm = (...names: string[]) =>
    h.run(h.connections.confirmReads("owner", connectionId, names));
  const reads = async () =>
    (await h.run(h.connections.projection(subject))).connections[0]?.readTools;
  return { connectionId, call, confirm, reads };
}

describe("a read-only grant", () => {
  it("sends nothing on the server's word alone", async () => {
    const h = harness();
    const r = await reader(h);
    expect(await code(r.call("search"))).toBe("read_only");
    expect(h.calls).toEqual([]);
  });

  it("stops at once when the server withdraws a confirmed tool's label", async () => {
    let labelled = true;
    const h = harness(() => [tool("wipe", { readOnlyHint: labelled })]);
    const r = await reader(h);
    await r.confirm("wipe");
    expect(await code(r.call("wipe"))).toBe("ok");
    labelled = false;
    expect(await code(r.call("wipe"))).toBe("read_only");
    expect(await r.reads()).toEqual([]);
    // Labelled again is still unconfirmed.
    labelled = true;
    expect(await code(r.call("wipe"))).toBe("read_only");
    expect(h.calls).toEqual(["wipe"]);
  });

  it("starts a tool the server adds as unconfirmed", async () => {
    const names = ["search"];
    const h = harness(() =>
      names.map((name) => tool(name, { readOnlyHint: true })),
    );
    const r = await reader(h);
    await r.confirm("search");
    names.push("export");
    expect(await code(r.call("export"))).toBe("read_only");
    expect(await code(r.call("search"))).toBe("ok");
    expect(await r.reads()).toEqual(["search"]);
  });

  it("caps what an MCP server may answer", async () => {
    const h = harness(undefined, () => new Response("x".repeat(5 * 2 ** 20)));
    const r = await reader(h);
    await r.confirm("search");
    const response = await r.call("search");
    await expect(response.text()).rejects.toMatchObject({ code: "too_large" });
  });

  it("gives up on an MCP answer that does not finish", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const h = harness(undefined, () => new Response(new ReadableStream()));
      const r = await reader(h);
      await r.confirm("search");
      const response = await r.call("search");
      const read = expect(response.text()).rejects.toMatchObject({
        code: "unavailable",
      });
      await vi.advanceTimersByTimeAsync(60_000);
      await read;
    } finally {
      vi.useRealTimers();
    }
  });

  it("sends only the MCP tools the server marks read-only", async () => {
    const h = harness();
    const { connectionId } = await h.run(
      h.connections.begin("owner", {
        requestId: "req-1",
        name: "notes",
        surface: { kind: "mcp", url },
        credential: { kind: "static", placement: "bearer" },
        secret: "proof-token",
      }),
    );
    const { grantVersion } = await h.run(
      h.connections.grant("owner", readGrant(connectionId)),
    );
    await h.run(h.connections.confirmReads("owner", connectionId, ["search"]));
    const projected = await h.run(h.connections.projection(subject));
    expect(projected.connections[0]?.readTools).toEqual(["search"]);
    const send = h.connections.egress(subject, { connectionId, grantVersion });
    const call = (name: string) =>
      send(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name },
        }),
        redirect: "manual",
      });
    expect(await code(call("search"))).toBe("ok");
    for (const name of ["add", "erase", "unheard_of"])
      expect(await code(call(name))).toBe("read_only");
    expect(h.calls).toEqual(["search"]);
    expect(new ConnectionsError("read_only").message).toBe(
      "This connection is read-only for now",
    );
  });

  it("names why an API write is not sent", async () => {
    const response = { responses: { "200": { description: "ok" } } };
    const preview = await normalizeOpenApi(
      JSON.stringify({
        openapi: "3.0.0",
        info: { title: "t", version: "1" },
        servers: [{ url: "https://api.example.com/v1" }],
        paths: {
          "/pets": {
            get: { operationId: "listPets", ...response },
            post: { operationId: "addPet", ...response },
          },
        },
      }),
    );
    const h = harness();
    const { connectionId } = await h.run(
      h.connections.begin("owner", {
        requestId: "req-api",
        name: "pets",
        surface: {
          kind: "openapi",
          baseUrl: "https://api.example.com/v1",
          table: preview.operations.filter((op) => op.status === "supported"),
        },
        credential: { kind: "static", placement: "bearer" },
        secret: "proof-token",
      }),
    );
    const { grantVersion } = await h.run(
      h.connections.grant("owner", readGrant(connectionId)),
    );
    expect(
      await code(
        h.run(
          h.connections.call(
            subject,
            { connectionId, grantVersion },
            { operation: "addPet", input: {} },
          ),
        ),
      ),
    ).toBe("read_only");
    expect(h.calls).toEqual([]);
  });
});

describe("an all-access grant saved before writes were refused", () => {
  it("sends no write once this host refuses Agent writes", async () => {
    const before = harness();
    const { connectionId } = await before.run(
      before.connections.begin("owner", {
        requestId: "req-1",
        name: "notes",
        surface: { kind: "mcp", url },
        credential: { kind: "static", placement: "bearer" },
        secret: "proof-token",
      }),
    );
    const { grantVersion } = await before.run(
      before.connections.grant("owner", {
        ...readGrant(connectionId),
        tools: "all",
      }),
    );
    const h = harness(undefined, undefined, {
      database: before.database,
      agentWrites: "refused",
    });
    const send = h.connections.egress(subject, { connectionId, grantVersion });
    expect(
      await code(
        send(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "add" },
          }),
          redirect: "manual",
        }),
      ),
    ).toBe("read_only");
    expect(h.calls).toEqual([]);
  });
});

describe("a request that repeats a key", () => {
  it("reaches the server as the one message that was judged", async () => {
    const h = harness();
    const { connectionId } = await reader(h);
    const { grantVersion } = await h.run(
      h.connections.grant("owner", readGrant(connectionId)),
    );
    const send = h.connections.egress(subject, { connectionId, grantVersion });
    h.bodies.length = 0;
    await send(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add"},"method":"tools/list"}',
      redirect: "manual",
    });
    expect(h.bodies).toEqual([
      '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"name":"add"}}',
    ]);
    expect(h.calls).toEqual([]);
  });
});
