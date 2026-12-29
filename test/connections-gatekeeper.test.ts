import { describe, expect, it, vi } from "vitest";
import {
  configuredConnectionsCustody,
  configuredComputerGitHub,
  configuredGitHubSignIn,
} from "../src/gatekeeper.js";

const bindings = {
  NANGO_SERVER_URL: "https://nango.example",
  NANGO_API_KEY: "synthetic-host-key",
  NANGO_CONNECTIONS_INTEGRATION_ID: "api-key",
} as const;

describe("optional Nango custody for connections", () => {
  it("reads a held key from Nango and never sends through its proxy", async () => {
    const asked: string[] = [];
    const http = vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      asked.push(new Request(input).url);
      return Promise.resolve(
        Response.json({ credentials: { type: "API_KEY", apiKey: "held-key" } }),
      );
    });
    try {
      const held = configuredConnectionsCustody(bindings);
      await expect(held?.read("connection-1")).resolves.toBe("held-key");
      expect(asked).toEqual([
        "https://nango.example/connection/connection-1?provider_config_key=api-key",
      ]);
    } finally {
      http.mockRestore();
    }
  });

  it.each([
    [404, { error: { code: "not_found" } }, "reconnect_required"],
    [503, { error: { code: "server_error" } }, "unavailable"],
    [200, { credentials: { type: "BASIC" } }, "unavailable"],
  ])(
    "answers a %s from Nango with a closed refusal",
    async (status, body, code) => {
      const http = vi
        .spyOn(globalThis, "fetch")
        .mockResolvedValue(Response.json(body, { status }));
      try {
        const held = configuredConnectionsCustody(bindings);
        await expect(held?.read("connection-1")).rejects.toMatchObject({
          code,
        });
      } finally {
        http.mockRestore();
      }
    },
  );

  it("is absent without its bindings, and a Hub then keeps sealed custody", () => {
    expect(configuredConnectionsCustody({})).toBeUndefined();
    expect(
      configuredConnectionsCustody(
        Object.fromEntries(
          Object.entries(bindings).filter(
            ([name]) => name !== "NANGO_CONNECTIONS_INTEGRATION_ID",
          ),
        ),
      ),
    ).toBeUndefined();
    expect(configuredConnectionsCustody(bindings)).toBeDefined();
  });

  it("offers GitHub only with the App's own sign-in, and pins its token to GitHub's API", () => {
    const signIn = {
      GITHUB_CLIENT_ID: "Iv1.synthetic",
      GITHUB_CLIENT_SECRET: "synthetic-client-secret",
    };
    expect(configuredGitHubSignIn(signIn)).toMatchObject({
      authorizationEndpoint: "https://github.com/login/oauth/authorize",
      apiOrigins: ["https://api.github.com"],
    });
    expect(
      configuredGitHubSignIn({ ...signIn, GITHUB_CLIENT_SECRET: " " }),
    ).toBeUndefined();
    const all = {
      ...bindings,
      ...signIn,
      NANGO_GITHUB_APP_INTEGRATION_ID: "github-app",
      GITHUB_APP_SLUG: "fungi-proof",
    };
    const callback = "https://hub.example/api/git/github/callback";
    expect(configuredComputerGitHub(all, callback)?.installUrl("t.s")).toBe(
      "https://github.com/apps/fungi-proof/installations/new?state=t.s",
    );
    for (const missing of [
      "GITHUB_CLIENT_ID",
      "GITHUB_CLIENT_SECRET",
      "GITHUB_APP_SLUG",
      "NANGO_GITHUB_APP_INTEGRATION_ID",
    ])
      expect(
        configuredComputerGitHub({ ...all, [missing]: "" }, callback),
      ).toBeUndefined();
    expect(configuredComputerGitHub(all, undefined)).toBeUndefined();
  });
});
