import {
  createGitHubRights,
  githubSignInProvider,
  type RepositoryProof,
} from "../src/github-rights.js";

export const callbackUrl = "https://hub.example/api/git/github/callback";
export const repository = { owner: "octo", name: "one" };
export const rights = () =>
  createGitHubRights({
    provider: githubSignInProvider({
      clientId: "Iv1.synthetic",
      clientSecret: "synthetic-client-secret",
    }),
    callbackUrl,
  });

/** GitHub for one signed-in person, by path; an unlisted path is a 404. */
export const github =
  (over: Readonly<Record<string, () => Response>> = {}) =>
  (input: string | URL | Request): Promise<Response> => {
    const url = new URL(input instanceof Request ? input.url : input);
    const answers = new Map<string, () => Response>([
      [
        "/login/oauth/access_token",
        () => Response.json({ access_token: "ghu_one", token_type: "bearer" }),
      ],
      ["/user", () => Response.json({ id: 11, login: "octo-person" })],
      [
        "/user/installations",
        () =>
          Response.json({
            installations: [
              {
                id: 4001,
                app_id: 99,
                account: { login: "Octo" },
                suspended_at: null,
              },
            ],
          }),
      ],
      [
        "/user/installations/4001/repositories",
        () =>
          Response.json({
            repositories: [
              {
                full_name: "octo/one",
                permissions: { pull: true, push: true },
              },
            ],
          }),
      ],
      ...Object.entries(over),
    ]);
    return Promise.resolve(
      answers.get(url.pathname)?.() ?? new Response("{}", { status: 404 }),
    );
  };
export const returned = {
  code: "code-1",
  iss: "https://github.com/login/oauth",
  codeVerifier: "v".repeat(43),
};

/** A proof as only GitHub's answers make one. */
export async function proven(): Promise<RepositoryProof> {
  const before = globalThis.fetch;
  globalThis.fetch = github();
  try {
    return await rights().prove(
      returned,
      repository,
      new AbortController().signal,
    );
  } finally {
    globalThis.fetch = before;
  }
}
