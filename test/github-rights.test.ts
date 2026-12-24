import { afterEach, expect, it, vi } from "vitest";
import {
  callbackUrl,
  github,
  proven,
  repository,
  returned,
  rights,
} from "./github-person.fixture.js";

afterEach(() => vi.unstubAllGlobals());
const signal = () => new AbortController().signal;
const prove = (over?: Parameters<typeof github>[0]) => {
  vi.stubGlobal("fetch", vi.fn(github(over)));
  return rights().prove(returned, repository, signal());
};
type Installation = Readonly<{
  id: number;
  app_id: number;
  account: Readonly<{ login: string }>;
  suspended_at: string | null;
}>;
const row = (over: Partial<Installation> = {}): Installation => ({
  id: 4001,
  app_id: 99,
  account: { login: "octo" },
  suspended_at: null,
  ...over,
});
const installations = (...rows: Installation[]) => ({
  "/user/installations": () => Response.json({ installations: rows }),
});
const repositories = (...rows: object[]) => ({
  "/user/installations/4001/repositories": () =>
    Response.json({ repositories: rows }),
});

it("sends the member to GitHub with PKCE and the Hub's own return page", async () => {
  const started = await rights().signIn("team.state");
  const page = new URL(started.authorizeUrl);
  expect(page.origin + page.pathname).toBe(
    "https://github.com/login/oauth/authorize",
  );
  expect(Object.fromEntries(page.searchParams)).toMatchObject({
    client_id: "Iv1.synthetic",
    redirect_uri: callbackUrl,
    state: "team.state",
    code_challenge_method: "S256",
  });
  expect(started.codeVerifier.length).toBeGreaterThanOrEqual(43);
  expect(started.authorizeUrl).not.toContain(started.codeVerifier);
});

it("proves one repository, through GitHub's own installation id, with the person's rights", async () => {
  expect(await proven()).toMatchObject({
    person: { id: 11, login: "octo-person" },
    repository,
    access: "push",
    installationId: 4001,
    appId: 99,
  });
  expect(
    await prove(
      repositories({
        full_name: "Octo/One",
        permissions: { pull: true, push: false },
      }),
    ),
  ).toMatchObject({ access: "read" });
});

it.each([
  ["no installation at all", installations()],
  [
    "an installation on another account",
    installations(row({ account: { login: "other" } })),
  ],
  [
    "a suspended installation",
    installations(row({ suspended_at: "2026-01-01T00:00:00Z" })),
  ],
  [
    "an installation without this repository",
    repositories({
      full_name: "octo/two",
      permissions: { pull: true, push: true },
    }),
  ],
  [
    "a repository the person cannot read",
    repositories({
      full_name: "octo/one",
      permissions: { pull: false, push: false },
    }),
  ],
  [
    "a repository GitHub gives no rights for",
    repositories({ full_name: "octo/one" }),
  ],
])("proves nothing from %s", async (_name, answers) => {
  await expect(prove(answers)).rejects.toMatchObject({
    code: "repository_not_installed",
  });
});

it("finds a repository beyond the first page", async () => {
  const page = Array.from({ length: 100 }, (_, index) => ({
    full_name: `octo/r${String(index)}`,
    permissions: { pull: true, push: true },
  }));
  let asked = 0;
  expect(
    await prove({
      "/user/installations/4001/repositories": () => {
        asked += 1;
        return Response.json({
          repositories:
            asked === 1
              ? page
              : [
                  {
                    full_name: "octo/one",
                    permissions: { pull: true, push: false },
                  },
                ],
        });
      },
    }),
  ).toMatchObject({ access: "read" });
});

it.each([
  [
    "a refused code",
    "denied",
    {
      "/login/oauth/access_token": () =>
        Response.json({ error: "bad_verification_code" }),
    },
  ],
  [
    "an outage",
    "unavailable",
    { "/user/installations": () => new Response("{}", { status: 502 }) },
  ],
  [
    "a rate limit",
    "rate_limited",
    { "/user": () => new Response("{}", { status: 429 }) },
  ],
  [
    "a redirect",
    "unavailable",
    {
      "/user": () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://elsewhere.example/" },
        }),
    },
  ],
  [
    "an unreadable answer",
    "invalid_response",
    { "/user/installations": () => Response.json({ installations: "all" }) },
  ],
] as const)("proves nothing from %s", async (_name, code, answers) => {
  await expect(prove(answers)).rejects.toMatchObject({ code });
});

it("refuses a return that names another issuer", async () => {
  vi.stubGlobal("fetch", vi.fn(github()));
  await expect(
    rights().prove(
      { ...returned, iss: "https://evil.example" },
      repository,
      signal(),
    ),
  ).rejects.toMatchObject({ code: "denied" });
  expect(globalThis.fetch).not.toHaveBeenCalled();
});

it("reads a person's rights now, and only for the same account", async () => {
  const person = { id: 11, login: "octo-person" };
  const now = (permission: string, id = 11) => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        github({
          "/repos/octo/one/collaborators/octo-person/permission": () =>
            Response.json({ permission, user: { id, login: "octo-person" } }),
        }),
      ),
    );
    return rights().current(person, repository, "ghs_app", signal());
  };
  expect(await now("admin")).toBe("push");
  expect(await now("write")).toBe("push");
  expect(await now("read")).toBe("read");
  await expect(now("none")).rejects.toMatchObject({ code: "denied" });
  await expect(now("write", 12)).rejects.toMatchObject({
    code: "reconnect_required",
  });
});

it("asks to connect again when GitHub says the repository was renamed or moved", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      github({
        "/repos/octo/one/collaborators/octo-person/permission": () =>
          new Response(null, {
            status: 301,
            headers: { Location: "https://api.github.com/repositories/7" },
          }),
      }),
    ),
  );
  await expect(
    rights().current(
      { id: 11, login: "octo-person" },
      repository,
      "ghs_app",
      signal(),
    ),
  ).rejects.toMatchObject({ code: "reconnect_required" });
  expect(globalThis.fetch).toHaveBeenCalledOnce();
});
