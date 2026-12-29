import * as Effect from "effect/Effect";
import { z } from "zod";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createSealedCustody,
  type ConnectionsError,
  type CustodyAdapter,
  type CustodyAddress,
} from "../src/connections/index.js";
import { createNangoCustody } from "../src/connections/nango.js";

afterEach(() => vi.unstubAllGlobals());

const secret = "conformance-secret";
const address: CustodyAddress = {
  ownerId: "owner-1",
  connectionId: "conn-1",
  credential: { kind: "static", placement: "bearer" },
};
type Json = string | number | boolean | null | Json[] | { [key: string]: Json };
/** What the upstream API saw: where the request went and the credential it carried. */
type Seen = { url: string; authorization: string | null };

/** A custodian under test and the upstream whose requests it should deliver. */
type Subject = Readonly<{
  name: string;
  make: () => { custody: CustodyAdapter; seen: Seen[] };
}>;

const nangoOptions = {
  serverUrl: "https://nango.example",
  apiKey: "synthetic-host-key",
  staticIntegrationId: "api-key",
} as const;

/** A disposable Nango: connection import and delete, and the proxy. */
function fakeNango(seen: Seen[]) {
  const held = new Map<string, { integration: string; credential: string }>();
  const json = (body: Json, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
  const fetch = async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (
      request.headers.get("authorization") !== `Bearer ${nangoOptions.apiKey}`
    )
      return json({ error: "unauthorized" }, 401);
    if (request.method === "POST" && url.pathname === "/connections") {
      const body = z
        .object({
          provider_config_key: z.string(),
          connection_id: z.string(),
          credentials: z.object({ apiKey: z.string() }),
        })
        .parse(await request.json());
      held.set(body.connection_id, {
        integration: body.provider_config_key,
        credential: body.credentials.apiKey,
      });
      return json({ connection_id: body.connection_id });
    }
    if (
      request.method === "DELETE" &&
      url.pathname.startsWith("/connections/")
    ) {
      const id = decodeURIComponent(url.pathname.split("/")[2] ?? "");
      return held.delete(id)
        ? json({ success: true })
        : json({ error: { code: "unknown_connection" } }, 400);
    }
    if (request.method === "GET" && url.pathname.startsWith("/connection/"))
      return held.has(decodeURIComponent(url.pathname.split("/")[2] ?? ""))
        ? json({ credentials: { type: "API_KEY", apiKey: "unread" } })
        : json({ error: { code: "not_found", message: "No connection" } }, 404);
    if (url.pathname.startsWith("/proxy/")) {
      const found = held.get(request.headers.get("connection-id") ?? "");
      if (found === undefined)
        return json(
          {
            error: {
              code: "server_error",
              message: "Failed to get connection",
            },
          },
          400,
        );
      seen.push({
        url:
          (request.headers.get("base-url-override") ?? "") +
          url.pathname.slice("/proxy".length) +
          url.search,
        authorization: `Bearer ${found.credential}`,
      });
      return json({ ok: true });
    }
    return json({ error: "no route" }, 404);
  };
  return { fetch };
}

const sealed: Subject = {
  name: "sealed",
  make: () => {
    const seen: Seen[] = [];
    const vault = new Map<string, string>();
    let counter = 0;
    return {
      seen,
      custody: createSealedCustody({
        vault: {
          put: ({ secret: value }) => {
            counter += 1;
            vault.set(`cred-${String(counter)}`, value);
            return Promise.resolve({ credentialId: `cred-${String(counter)}` });
          },
          withSecret: (id, action) => {
            const value = vault.get(id);
            return value === undefined
              ? Promise.reject(
                  Object.assign(new Error("absent"), { code: "absent" }),
                )
              : Promise.resolve(action(value));
          },
          remove: (id) =>
            Promise.resolve(vault.delete(id) ? "deleted" : "absent"),
        },
        send: (request) => {
          seen.push({
            url: request.url,
            authorization: request.headers.get("authorization"),
          });
          return Promise.resolve(Response.json({ ok: true }));
        },
      }),
    };
  },
};
const nango: Subject = {
  name: "nango",
  make: () => {
    const seen: Seen[] = [];
    vi.stubGlobal("fetch", fakeNango(seen).fetch);
    return { seen, custody: createNangoCustody(nangoOptions) };
  },
};

const run = <A>(effect: Effect.Effect<A, ConnectionsError>) =>
  Effect.runPromise(effect);
const code = (effect: Effect.Effect<unknown, ConnectionsError>) =>
  Effect.runPromise(
    Effect.match(effect, {
      onSuccess: () => "ok",
      onFailure: (error) => error.code,
    }),
  );

/** A failed proxy response also refuses use. */
const proxyCode = (effect: Effect.Effect<Response, ConnectionsError>) =>
  Effect.runPromise(
    Effect.match(effect, {
      onSuccess: (response) => (response.ok ? "ok" : "refused"),
      onFailure: (error) => error.code,
    }),
  );

/** The laws every custodian keeps, whatever it stores and wherever it sends. */
describe.each([sealed, nango])("custody conformance: $name", (subject) => {
  it("keeps a credential it can use but never show", async () => {
    const { custody, seen } = subject.make();
    const locator = await run(custody.put(address, secret));
    expect(locator).not.toContain(secret);
    const response = await run(
      custody.inject(
        address,
        locator,
        new Request("https://api.example.com/v1/pets?limit=1"),
      ),
    );
    expect(await response.json()).toEqual({ ok: true });
    // Exactly one request left, to the destination asked for, carrying the credential.
    expect(seen).toEqual([
      {
        url: "https://api.example.com/v1/pets?limit=1",
        authorization: `Bearer ${secret}`,
      },
    ]);
  });

  it("refuses a locator it does not hold, and sends nothing", async () => {
    const { custody, seen } = subject.make();
    const refused = await proxyCode(
      custody.inject(
        address,
        "nobody",
        new Request("https://api.example.com/"),
      ),
    );
    expect(["refused", "reconnect_required", "unavailable"]).toContain(refused);
    expect(seen).toEqual([]);
  });

  it("removes once, reports absence after, and stops serving the credential", async () => {
    const { custody, seen } = subject.make();
    const locator = await run(custody.put(address, secret));
    expect(await run(custody.remove(address, locator))).toBe("deleted");
    expect(await run(custody.remove(address, locator))).toBe("absent");
    expect(
      await proxyCode(
        custody.inject(
          address,
          locator,
          new Request("https://api.example.com/"),
        ),
      ),
    ).not.toBe("ok");
    expect(seen).toEqual([]);
  });
});

it.each([
  { kind: "oauth", provider: "gh" },
  { kind: "oauth" },
  { kind: "none" },
] satisfies CustodyAddress["credential"][])(
  "Nango holds only pasted credentials: %j is refused before Nango is asked",
  async (credential) => {
    const asked = vi.fn();
    vi.stubGlobal("fetch", asked);
    const custody = createNangoCustody(nangoOptions);
    const other = { ...address, credential };
    expect(await code(custody.put(other, secret))).toBe("unsupported");
    expect(
      await code(
        custody.inject(other, "held", new Request("https://api.example.com/")),
      ),
    ).toBe("unsupported");
    expect(asked).not.toHaveBeenCalled();
  },
);

it.each([
  ["a static key under the connection's own id", "static", "conn-1", "held"],
  ["a static key under a vault id", "static", "cred-1", "sealed"],
  ["a sign-in's tokens", "oauth", "cred-2", "sealed"],
  ["a held key that was cleared first", "none", "conn-1", "held"],
] as const)(
  "%s is deleted from the %s store",
  async (_name, kind, locator, store) => {
    const removed: string[] = [];
    const custody = createSealedCustody({
      vault: {
        put: () => Promise.reject(new Error("unused")),
        withSecret: () => Promise.reject(new Error("unused")),
        remove: () => {
          removed.push("sealed");
          return Promise.resolve("deleted");
        },
      },
      send: () => Promise.reject(new Error("unused")),
      held: {
        read: () => Promise.reject(new Error("unused")),
        remove: () => {
          removed.push("held");
          return Promise.resolve("deleted");
        },
      },
    });
    const at: CustodyAddress = {
      ...address,
      credential: kind === "static" ? { kind, placement: "bearer" } : { kind },
    };
    await run(custody.remove(at, locator));
    expect(removed).toEqual([store]);
  },
);

it.each([500, 502, 503, 504])(
  "keeps a proxy %s from being attributed to the connected service",
  async (status) => {
    vi.stubGlobal("fetch", () =>
      Promise.resolve(
        new Response(
          "Private proxy failure details must not reach the caller",
          { status },
        ),
      ),
    );
    const custody = createNangoCustody(nangoOptions);
    expect(
      await code(
        custody.inject(
          address,
          "held-connection",
          new Request("https://api.example.com/v1/pets"),
        ),
      ),
    ).toBe("unavailable");
  },
);

it.each([400, 401, 403, 404, 429])(
  "preserves the service's ordinary %s refusal through the proxy",
  async (status) => {
    vi.stubGlobal("fetch", () =>
      Promise.resolve(new Response("refused", { status })),
    );
    const response = await run(
      createNangoCustody(nangoOptions).inject(
        address,
        "held-connection",
        new Request("https://api.example.com/v1/pets"),
      ),
    );
    expect(response.status).toBe(status);
    expect(await response.text()).toBe("refused");
  },
);

const proxied = (answers: (path: string) => Response) => {
  const asked: string[] = [];
  vi.stubGlobal("fetch", (input: URL) => {
    asked.push(input.pathname);
    return Promise.resolve(answers(input.pathname));
  });
  const custody = createNangoCustody(nangoOptions);
  return {
    asked,
    send: () =>
      custody.inject(
        address,
        "held-connection",
        new Request("https://api.example.com/v1/pets"),
      ),
  };
};
/** What Nango's proxy says for a connection it does not hold. */
const cannotUse = () =>
  Response.json(
    { error: { code: "server_error", message: "Failed to get connection" } },
    { status: 400 },
  );

it("asks Nango itself before a refusal ends a connection", async () => {
  const gone = proxied((path) =>
    path.startsWith("/proxy/")
      ? cannotUse()
      : Response.json({ error: { code: "not_found" } }, { status: 404 }),
  );
  expect(await code(gone.send())).toBe("reconnect_required");
  expect(gone.asked).toEqual(["/proxy/v1/pets", "/connection/held-connection"]);
});

it.each([
  ["still holds it", () => Response.json({ credentials: {} })],
  ["has no such page", () => new Response("no route", { status: 404 })],
  [
    "lost its integration",
    () =>
      Response.json(
        { error: { code: "unknown_provider_config" } },
        { status: 400 },
      ),
  ],
  ["is down", () => new Response("down", { status: 503 })],
])(
  "a service copying Nango's words ends nothing when Nango %s",
  async (_name, answer) => {
    const copied = proxied((path) =>
      path.startsWith("/proxy/") ? cannotUse() : answer(),
    );
    const response = await run(copied.send());
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({
      error: { code: "server_error" },
    });
  },
);

it("does not ask Nango about a service's ordinary refusal", async () => {
  const refused = proxied(() =>
    Response.json({ error: { code: "bad_filter" } }, { status: 400 }),
  );
  expect((await run(refused.send())).status).toBe(400);
  expect(refused.asked).toEqual(["/proxy/v1/pets"]);
});

it.each([
  ["isn't UTF-8", Uint8Array.from([0x7b, 0xe9, 0xff, 0x7d])],
  ["is over the limit", new Uint8Array(5 * 1024 * 1024).fill(0x20)],
])("hands back a service's 400 whole when its body %s", async (_name, body) => {
  // In parts, as a network body comes: the rest waits for whoever reads it.
  const parts = () => {
    let at = 0;
    return new ReadableStream<Uint8Array>({
      pull(controller) {
        if (at >= body.byteLength) controller.close();
        else controller.enqueue(body.slice(at, (at += 16 * 1024)));
      },
    });
  };
  const refused = proxied(() => new Response(parts(), { status: 400 }));
  const response = await run(refused.send());
  expect(response.status).toBe(400);
  const answered = new Uint8Array(await response.arrayBuffer());
  expect(Buffer.compare(answered, body)).toBe(0);
  expect(refused.asked).toEqual(["/proxy/v1/pets"]);
});

it.each(["POST", "PUT", "PATCH", "DELETE"])(
  "does not invite a blind retry after an ambiguous proxy failure on %s",
  async (method) => {
    const sent = vi.fn(() =>
      Promise.resolve(new Response("private failure", { status: 503 })),
    );
    vi.stubGlobal("fetch", sent);
    await expect(
      run(
        createNangoCustody(nangoOptions).inject(
          address,
          "held-connection",
          new Request("https://api.example.com/v1/pets", { method }),
        ),
      ),
    ).rejects.toMatchObject({
      code: "outcome_unknown",
      message:
        "This change may have gone through. Check the connected service before trying it again.",
    });
    expect(sent).toHaveBeenCalledTimes(1);
  },
);

it.each(["GET", "HEAD", "OPTIONS"])(
  "keeps the existing unavailable cause for a safe %s read",
  async (method) => {
    const sent = vi.fn(() =>
      Promise.resolve(new Response(null, { status: 503 })),
    );
    vi.stubGlobal("fetch", sent);
    expect(
      await code(
        createNangoCustody(nangoOptions).inject(
          address,
          "held-connection",
          new Request("https://api.example.com/v1/pets", { method }),
        ),
      ),
    ).toBe("unavailable");
    expect(sent).toHaveBeenCalledTimes(1);
  },
);

it.each(
  ["POST", "PUT", "PATCH", "DELETE"].flatMap((method) =>
    ["connection", "timeout"].map((kind) => ({ method, kind })),
  ),
)(
  "warns to check first when a dispatched $method fails with $kind",
  async ({ method, kind }) => {
    const controller = new AbortController();
    const sent = vi.fn(
      (_input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        if (kind === "connection")
          return Promise.reject(new TypeError("synthetic connection lost"));
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener(
            "abort",
            () => {
              reject(new DOMException("synthetic timeout", "TimeoutError"));
            },
            { once: true },
          );
          controller.abort(
            new DOMException("synthetic timeout", "TimeoutError"),
          );
        });
      },
    );
    vi.stubGlobal("fetch", sent);
    await expect(
      run(
        createNangoCustody(nangoOptions).inject(
          address,
          "held-connection",
          new Request("https://api.example.com/v1/pets", {
            method,
            signal: controller.signal,
          }),
        ),
      ),
    ).rejects.toMatchObject({
      code: "outcome_unknown",
      message:
        "This change may have gone through. Check the connected service before trying it again.",
    });
    expect(sent).toHaveBeenCalledTimes(1);
  },
);

it("keeps a failed read unavailable after dispatch", async () => {
  vi.stubGlobal("fetch", () =>
    Promise.reject(new TypeError("synthetic connection lost")),
  );
  expect(
    await code(
      createNangoCustody(nangoOptions).inject(
        address,
        "held-connection",
        new Request("https://api.example.com/v1/pets"),
      ),
    ),
  ).toBe("unavailable");
});

it("does not claim a write may have run when it was cancelled before dispatch", async () => {
  const controller = new AbortController();
  controller.abort();
  const sent = vi.fn<typeof fetch>();
  vi.stubGlobal("fetch", sent);
  expect(
    await code(
      createNangoCustody(nangoOptions).inject(
        address,
        "held-connection",
        new Request("https://api.example.com/v1/pets", {
          method: "POST",
          signal: controller.signal,
        }),
      ),
    ),
  ).toBe("unavailable");
  expect(sent).not.toHaveBeenCalled();
});
