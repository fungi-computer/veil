import { answerWithin, NoAnswerError } from "@fungi.computer/cairn/deadline";
import * as Schema from "effect/Schema";
import {
  ConnectionsError,
  type StaticOAuthProvider,
} from "./connections/contract.js";
import {
  finishStaticAuthorization,
  startStaticAuthorization,
} from "./connections/oauth-provider.js";
import { VeilError } from "./index.js";

/** GitHub's REST API: the only place a person's GitHub token goes. */
const GITHUB_API = "https://api.github.com";
/** GitHub's own OAuth metadata names this issuer and returns it as `iss`. */
const GITHUB_ISSUER = "https://github.com/login/oauth";
const PAGE_SIZE = 100;
/** How long one question to GitHub may take. */
const githubLimitMs = 20_000;
/** 10,000 repositories in one installation; past that the answer is unknown, not no. */
const PAGE_LIMIT = 100;

export type GitHubRepository = Readonly<{ owner: string; name: string }>;
export type GitHubPerson = Readonly<{ id: number; login: string }>;
/** What one person may do in one repository. No entry means nothing. */
export type RepositoryAccess = "read" | "push";

/**
 * GitHub's own answer that one person can open one repository through one
 * installation of our App. Only `prove` makes one; the constructor stays in
 * this module, so no installation id from a URL can take its place.
 */
class RepositoryProof {
  readonly #made = true;
  constructor(
    readonly person: GitHubPerson,
    readonly repository: GitHubRepository,
    readonly access: RepositoryAccess,
    readonly installationId: number,
    readonly appId: number,
  ) {}
  static made(value: RepositoryProof): boolean {
    return #made in value && value.#made;
  }
}
export type { RepositoryProof };
/** Whether `prove` made this value; a lookalike object did not come from GitHub. */
export const isRepositoryProof = (value: RepositoryProof): boolean =>
  RepositoryProof.made(value);

const personSchema = Schema.Struct({
  id: Schema.Number,
  login: Schema.NonEmptyString,
});
const installationsSchema = Schema.Struct({
  installations: Schema.Array(
    Schema.Struct({
      id: Schema.Number,
      app_id: Schema.Number,
      // An enterprise account has a slug and no login; it owns no repository.
      account: Schema.NullOr(
        Schema.Struct({ login: Schema.optional(Schema.String) }),
      ),
      suspended_at: Schema.optional(Schema.NullOr(Schema.String)),
    }),
  ),
});
const repositoriesSchema = Schema.Struct({
  repositories: Schema.Array(
    Schema.Struct({
      full_name: Schema.NonEmptyString,
      permissions: Schema.optional(
        Schema.Struct({ pull: Schema.Boolean, push: Schema.Boolean }),
      ),
    }),
  ),
});
const collaboratorSchema = Schema.Struct({
  permission: Schema.String,
  user: Schema.NullOr(personSchema),
});

const same = (left: string, right: string) =>
  left.toLowerCase() === right.toLowerCase();
const segment = (value: string) => {
  if (value === "." || value === "..") throw new VeilError("invalid_input");
  return encodeURIComponent(value);
};

/** One GitHub REST read; a redirect is a refusal, and bodies never enter errors. */
async function read<A, I>(
  path: string,
  token: string,
  schema: Schema.Codec<A, I>,
  signal: AbortSignal,
): Promise<A> {
  let response: Response;
  try {
    response = await answerWithin(
      { service: "GitHub", ms: githubLimitMs, signal },
      (bounded) =>
        fetch(new URL(path, GITHUB_API), {
          headers: {
            Accept: "application/vnd.github+json",
            Authorization: `Bearer ${token}`,
            "User-Agent": "fungi-computer",
            "X-GitHub-Api-Version": "2022-11-28",
          },
          redirect: "manual",
          signal: bounded,
        }),
    );
  } catch (cause) {
    throw new VeilError(signal.aborted ? "cancelled" : "unavailable", cause);
  }
  if (!response.ok) {
    await response.body?.cancel();
    if (
      response.status === 429 ||
      (response.status === 403 &&
        response.headers.get("X-RateLimit-Remaining") === "0")
    )
      throw new VeilError("rate_limited");
    if (response.status === 404)
      throw new VeilError("repository_not_installed");
    // 401 is about the token; only the caller knows whether it can get another.
    if (response.status === 401) throw new VeilError("expired");
    // Renamed or moved for good: the name we were given is no longer this one.
    if (response.status === 301) throw new VeilError("reconnect_required");
    throw new VeilError(response.status === 403 ? "denied" : "unavailable");
  }
  try {
    return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(
      await response.text(),
    );
  } catch (cause) {
    throw new VeilError("invalid_response", cause);
  }
}

/** The App's sign-in as an ordinary OAuth provider, its token kept to GitHub's API. */
export const githubSignInProvider = (
  client: Readonly<{ clientId: string; clientSecret: string }>,
): StaticOAuthProvider => ({
  issuer: GITHUB_ISSUER,
  authorizationEndpoint: "https://github.com/login/oauth/authorize",
  tokenEndpoint: "https://github.com/login/oauth/access_token",
  client: { client_id: client.clientId, client_secret: client.clientSecret },
  apiOrigins: [GITHUB_API],
});

/**
 * The one answer to "does this person have this repository, and with which
 * rights". GitHub sends an installation id in a plain URL parameter that
 * anyone can change, so nothing here reads one: the person signs in, and
 * GitHub says which installations and repositories that person can open.
 */
export function createGitHubRights(
  options: Readonly<{
    provider: StaticOAuthProvider;
    /** The Hub page GitHub returns the signed-in member to. */
    callbackUrl: string;
    now?: () => number;
  }>,
) {
  const { provider, callbackUrl } = options;
  const redeem = async (
    returned: Readonly<{
      code: string;
      iss: string | undefined;
      codeVerifier: string;
    }>,
    signal: AbortSignal,
  ): Promise<string> => {
    try {
      const bundle = await finishStaticAuthorization({
        provider,
        bundle: {
          authorizationServerUrl: provider.issuer,
          provider: "github",
          client: provider.client,
          codeVerifier: returned.codeVerifier,
          resource: undefined,
          tokens: undefined,
        },
        callbackUrl,
        code: returned.code,
        iss: returned.iss,
        now: (options.now ?? Date.now)(),
        fetch: (url, init) =>
          answerWithin(
            { service: "GitHub", ms: githubLimitMs, signal },
            (bounded) =>
              fetch(url, { ...init, redirect: "manual", signal: bounded }),
          ),
      });
      if (bundle.tokens === undefined) throw new ConnectionsError("denied");
      return bundle.tokens.access_token;
    } catch (cause) {
      // Workers and Node report a request that never got an answer as a TypeError.
      throw new VeilError(
        signal.aborted
          ? "cancelled"
          : cause instanceof TypeError || cause instanceof NoAnswerError
            ? "unavailable"
            : "denied",
        cause,
      );
    }
  };
  /** Installations of our App on the repository's owner that this person can open. */
  const installationsOf = async (
    owner: string,
    token: string,
    signal: AbortSignal,
  ) => {
    const found = [];
    for (let page = 1; page <= PAGE_LIMIT; page += 1) {
      const { installations } = await read(
        `/user/installations?per_page=${String(PAGE_SIZE)}&page=${String(page)}`,
        token,
        installationsSchema,
        signal,
      );
      for (const row of installations)
        if (
          row.account?.login !== undefined &&
          same(row.account.login, owner) &&
          (row.suspended_at ?? null) === null
        )
          found.push(row);
      if (installations.length < PAGE_SIZE) return found;
    }
    throw new VeilError("unavailable");
  };
  const accessThrough = async (
    installationId: number,
    repository: GitHubRepository,
    token: string,
    signal: AbortSignal,
  ): Promise<RepositoryAccess | undefined> => {
    const fullName = `${repository.owner}/${repository.name}`;
    for (let page = 1; page <= PAGE_LIMIT; page += 1) {
      const { repositories } = await read(
        `/user/installations/${String(installationId)}/repositories?per_page=${String(PAGE_SIZE)}&page=${String(page)}`,
        token,
        repositoriesSchema,
        signal,
      );
      const row = repositories.find((entry) => same(entry.full_name, fullName));
      if (row !== undefined) {
        if (row.permissions?.pull !== true) return undefined;
        return row.permissions.push ? "push" : "read";
      }
      if (repositories.length < PAGE_SIZE) return undefined;
    }
    throw new VeilError("unavailable");
  };
  return {
    /** The GitHub page to send the member to, and the PKCE verifier to keep. */
    async signIn(
      state: string,
    ): Promise<{ authorizeUrl: string; codeVerifier: string }> {
      const started = await startStaticAuthorization({
        providerId: "github",
        provider,
        scope: undefined,
        callbackUrl,
        state,
      });
      if (started.bundle.codeVerifier === undefined)
        throw new VeilError("unavailable");
      return {
        authorizeUrl: started.authorizeUrl,
        codeVerifier: started.bundle.codeVerifier,
      };
    },
    /**
     * Redeem the member's return and ask GitHub, as that person, for exactly
     * this repository. Every doubt throws. The person's token lives only for
     * this call; it is never stored or returned.
     */
    async prove(
      returned: Readonly<{
        code: string;
        iss: string | undefined;
        codeVerifier: string;
      }>,
      repository: GitHubRepository,
      signal: AbortSignal,
    ): Promise<RepositoryProof> {
      const token = await redeem(returned, signal);
      const person = await read("/user", token, personSchema, signal);
      for (const row of await installationsOf(
        repository.owner,
        token,
        signal,
      )) {
        const access = await accessThrough(row.id, repository, token, signal);
        if (access !== undefined)
          return new RepositoryProof(
            person,
            repository,
            access,
            row.id,
            row.app_id,
          );
      }
      throw new VeilError("repository_not_installed");
    },
    /**
     * What the person may do now, asked with the App's own installation token.
     * A renamed account no longer answers to its old login, so the id must
     * match too; otherwise the member connects again.
     */
    async current(
      person: GitHubPerson,
      repository: GitHubRepository,
      installationToken: string,
      signal: AbortSignal,
    ): Promise<RepositoryAccess> {
      const answer = await read(
        `/repos/${segment(repository.owner)}/${segment(repository.name)}/collaborators/${segment(person.login)}/permission`,
        installationToken,
        collaboratorSchema,
        signal,
      );
      if (answer.user?.id !== person.id)
        throw new VeilError("reconnect_required");
      switch (answer.permission) {
        case "admin":
        case "write":
          return "push";
        case "read":
          return "read";
        default:
          throw new VeilError("denied");
      }
    },
  };
}
export type GitHubRights = ReturnType<typeof createGitHubRights>;
