import * as Schema from "effect/Schema";
import { ConnectionsError } from "./connections/contract.js";
import { isRepositoryProof, type RepositoryProof } from "./github-rights.js";
import { createNangoCustodyHttp } from "./nango-custody-http.js";

export type {
  GitHubPerson,
  GitHubRepository,
  GitHubRights,
  RepositoryAccess,
  RepositoryProof,
} from "./github-rights.js";

const tokenResponse = Schema.Struct({
  credentials: Schema.Struct({
    access_token: Schema.NonEmptyString,
    expires_at: Schema.optional(Schema.String),
  }),
});
const heldResponse = Schema.Struct({ connection_id: Schema.NonEmptyString });

/**
 * Nango's `github-app` integration as the one source of a Computer's GitHub
 * token. Nango holds the App's credentials and returns an installation token.
 * The token is read here, in memory, to be placed on a request to GitHub; it
 * is never stored, listed or sent anywhere else.
 *
 * A connection exists only because `hold` was given GitHub's own proof.
 */
export function createGitHubAppCustody(
  options: Readonly<{
    serverUrl: string;
    apiKey: string;
    appIntegrationId: string;
  }>,
) {
  const http = createNangoCustodyHttp(options);
  const call = async (
    path: string,
    signal: AbortSignal,
    init: RequestInit & { headers?: Headers },
  ) => {
    try {
      return await http.call(path, signal, init);
    } catch (cause) {
      throw new ConnectionsError("unavailable", { cause });
    }
  };
  const decoded = async <A, I>(
    response: Response,
    schema: Schema.Codec<A, I>,
  ): Promise<A> => {
    try {
      return Schema.decodeUnknownSync(Schema.fromJsonString(schema))(
        await response.text(),
      );
    } catch (cause) {
      throw new ConnectionsError("invalid_response", { cause });
    }
  };
  return {
    /** Have Nango hold the proven installation under a locator the Team chose. */
    hold: async (
      ownerId: string,
      locator: string,
      proof: RepositoryProof,
      signal: AbortSignal,
    ): Promise<void> => {
      if (!isRepositoryProof(proof)) throw new ConnectionsError("denied");
      const installation = {
        app_id: String(proof.appId),
        installation_id: String(proof.installationId),
      };
      const response = await call("/connections", signal, {
        method: "POST",
        headers: new Headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          provider_config_key: options.appIntegrationId,
          connection_id: locator,
          credentials: { type: "APP", ...installation },
          // Nango refreshes from the connection's own configuration.
          connection_config: installation,
          tags: { veil_team_id: ownerId },
        }),
      });
      if (!response.ok) {
        await response.body?.cancel();
        throw new ConnectionsError("unavailable");
      }
      const held = await decoded(response, heldResponse);
      if (held.connection_id !== locator)
        throw new ConnectionsError("invalid_response");
    },
    remove: async (locator: string, signal: AbortSignal) => {
      try {
        return await http.removeConnection(
          locator,
          options.appIntegrationId,
          signal,
        );
      } catch (cause) {
        throw new ConnectionsError("unavailable", { cause });
      }
    },
    /**
     * A current installation token. `fresh` asks Nango to refresh it first.
     * A connection Nango no longer holds, or whose App access GitHub ended,
     * is `reconnect_required`; an outage is `unavailable`.
     */
    token: async (
      locator: string,
      fresh: boolean,
      signal: AbortSignal,
    ): Promise<string> => {
      const query = new URLSearchParams({
        provider_config_key: options.appIntegrationId,
      });
      if (fresh) query.set("force_refresh", "true");
      const response = await call(
        `/connection/${encodeURIComponent(locator)}?${query.toString()}`,
        signal,
        {},
      );
      if ([400, 401, 403, 404].includes(response.status)) {
        await response.body?.cancel();
        throw new ConnectionsError("reconnect_required");
      }
      if (!response.ok) {
        await response.body?.cancel();
        throw new ConnectionsError("unavailable");
      }
      return (await decoded(response, tokenResponse)).credentials.access_token;
    },
  };
}
export type GitHubAppCustody = ReturnType<typeof createGitHubAppCustody>;
