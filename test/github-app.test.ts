import { afterEach, expect, it, vi } from "vitest";
import { ConnectionsError } from "../src/connections/contract.js";
import { createGitHubAppCustody } from "../src/github-app.js";
import { VeilError } from "../src/index.js";
import { proven } from "./github-person.fixture.js";

afterEach(() => vi.unstubAllGlobals());

const options = {
  serverUrl: "https://nango.example",
  apiKey: "synthetic-host-key",
  appIntegrationId: "github-app",
} as const;
const signal = () => new AbortController().signal;

const stub = (respond: (url: URL) => Response) => {
  const seen: URL[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: string | URL | Request) => {
      const url = new URL(input instanceof Request ? input.url : input);
      seen.push(url);
      return Promise.resolve(respond(url));
    }),
  );
  return seen;
};
const installation = (token = "ghs_installation") =>
  Response.json({ credentials: { type: "APP", access_token: token } });

it("reads Nango's current installation token for this App integration only", async () => {
  const seen = stub(() => installation());
  const app = createGitHubAppCustody(options);
  expect(await app.token("conn-1", false, signal())).toBe("ghs_installation");
  expect(seen[0]?.pathname).toBe("/connection/conn-1");
  expect(seen[0]?.searchParams.get("provider_config_key")).toBe("github-app");
  expect(seen[0]?.searchParams.has("force_refresh")).toBe(false);
  await app.token("conn-1", true, signal());
  expect(seen[1]?.searchParams.get("force_refresh")).toBe("true");
});

it("treats a connection Nango lost as reconnect-required, an outage as unavailable, and an odd body as invalid", async () => {
  const app = createGitHubAppCustody(options);
  const outcome = async () => {
    try {
      await app.token("conn-1", false, signal());
      return "ok";
    } catch (error) {
      return error instanceof ConnectionsError || error instanceof VeilError
        ? error.code
        : "unexpected";
    }
  };
  for (const [status, answer, code] of [
    [404, "not_found", "reconnect_required"],
    // Nango's answer for every failed renewal, a GitHub outage included.
    [400, "invalid_credentials", "expired"],
    // About this host's own Nango key or its route, never the link.
    [401, "unauthorized", "unavailable"],
    [403, "forbidden", "unavailable"],
    [404, "no_route", "unavailable"],
    [500, "server_error", "unavailable"],
  ] as const) {
    stub(() => Response.json({ error: { code: answer } }, { status }));
    expect(await outcome()).toBe(code);
  }
  stub(() => Response.json({ credentials: {} }));
  expect(await outcome()).toBe("invalid_response");
});

it("has Nango hold only an installation GitHub proved, never a number someone wrote down", async () => {
  const sent: unknown[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: URL, init: RequestInit) => {
      sent.push(await new Request(url, init).json());
      return Response.json({ connection_id: "vlc_1" });
    }),
  );
  const app = createGitHubAppCustody(options);
  const proof = await proven();
  await app.hold("team-1", "vlc_1", proof, signal());
  expect(sent).toEqual([
    {
      provider_config_key: "github-app",
      connection_id: "vlc_1",
      credentials: { type: "APP", app_id: "99", installation_id: "4001" },
      connection_config: { app_id: "99", installation_id: "4001" },
      tags: { veil_team_id: "team-1" },
    },
  ]);
  // The same facts without GitHub behind them are refused before Nango hears.
  const forged = structuredClone(proof);
  await expect(
    app.hold("team-1", "vlc_2", forged, signal()),
  ).rejects.toMatchObject({ code: "denied" });
  expect(sent).toHaveLength(1);
});
