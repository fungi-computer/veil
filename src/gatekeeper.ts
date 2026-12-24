import {
  createOpenApiDoor,
  type OpenApiCredentialKeyring,
  type OpenApiCredentialStore,
  type OpenApiOAuthProvider,
  type OpenApiDoorOptions,
} from "./openapi.js";
import { createOpenApiEffects, type OpenApiEffects } from "./openapi-effect.js";
import { createDnsOverHttpsResolver } from "./model-key-network.js";
import type { PublicConnect } from "./public-fetch.js";
import {
  type CustodyAdapter,
  type StaticOAuthProvider,
} from "./connections/contract.js";
import { createGitHubAppCustody, type GitHubAppCustody } from "./github-app.js";
import {
  createGitHubRights,
  githubSignInProvider,
  type GitHubRights,
} from "./github-rights.js";
import { createNangoCustody } from "./connections/nango.js";
import { createWebhookTriggerSecrets } from "./webhook-trigger-secrets.js";
import { createNangoModelKeyCustodian } from "./nango-model-keys.js";
import { createNangoWorldSeatCustodian } from "./nango-world-seat.js";
import { worldSeatEndpoint, type WorldSeatCustodian } from "./world-seat.js";
import type { ModelKeyCustodian } from "./model-keys.js";
import {
  createModelKeyEgress,
  createModelKeyGrants,
  type ModelKeyGrants,
} from "./model-key-grants.js";
import { VeilError } from "./index.js";
import {
  createProviderEgress,
  providerFetch,
  type KeyedRoute,
  type KeyedRoutes,
  type ProviderEgress,
  type ProviderKeyBindings,
  type ProviderRoute,
} from "./provider-egress.js";
import * as Schema from "effect/Schema";

/**
 * The Gatekeeper: the one place the Hub's Nango key,
 * provider/model-key integration ids, and platform provider keys (Camel, the
 * AI Gateway token, Parallel) are read out of the Worker environment and
 * turned into a custodian or egress. These `configured*` functions are the custody
 * boundary (`V1`): the Hub hands them its own `env` object opaquely and gets
 * back an opaque custodian/egress handle, never the secret values themselves.
 * No file outside `packages/veil` may read `env.NANGO_*` or
 * `env.WEBHOOK_TRIGGER_MASTER_KEY`, `env.CAMEL_API_KEY`,
 * `env.AI_GATEWAY_AUTH_TOKEN` or `env.PARALLEL_API_KEY` directly; the static
 * boundary test `apps/hub/test/veil-custody-boundary.test.ts` enforces it.
 * Hub code reaches a provider only through `configuredProviderEgress`.
 */

export { providerFetch };
export type { KeyedRoute, KeyedRoutes, ProviderEgress, ProviderRoute };

/** Private Worker bindings, never Team storage or public response fields. */
export type VeilBindings = ProviderKeyBindings &
  Readonly<{
    WEBHOOK_TRIGGER_MASTER_KEY?: string;
    /** Dedicated custody root for Team OpenAPI API-key/bearer credentials. */
    OPENAPI_CREDENTIAL_MASTER_KEY?: string;
    OPENAPI_CREDENTIAL_KEY_ID?: string;
    /** JSON object of retired key ids to keys, kept only while a rotation rewraps. */
    OPENAPI_CREDENTIAL_PREVIOUS_KEYS?: string;
    NANGO_SERVER_URL?: string;
    NANGO_API_KEY?: string;
    /** The Nango `github-app` integration that hands a Computer its installation token. */
    NANGO_GITHUB_APP_INTEGRATION_ID?: string;
    /** The Fungi GitHub App's own sign-in: it proves who may open a repository. */
    GITHUB_CLIENT_ID?: string;
    GITHUB_CLIENT_SECRET?: string;
    /** The App's name in `github.com/apps/<slug>`, where a person installs it. */
    GITHUB_APP_SLUG?: string;
    /** API-key integration that holds pasted credentials for Team connections. */
    NANGO_CONNECTIONS_INTEGRATION_ID?: string;
    /** Nango API-key integrations holding Team and personal model keys. */
    NANGO_ANTHROPIC_KEY_INTEGRATION_ID?: string;
    NANGO_OPENAI_KEY_INTEGRATION_ID?: string;
    NANGO_OPENROUTER_KEY_INTEGRATION_ID?: string;
    /** A bearer-token integration used with a per-key base URL override. */
    NANGO_OPENAI_COMPATIBLE_KEY_INTEGRATION_ID?: string;
    /** A bearer-token integration holding App world-seat tokens. */
    NANGO_WORLD_INTEGRATION_ID?: string;
    /**
     * Exactly `enabled` only in a local/dev Hub (the checked-in local Worker
     * config). It admits a loopback world seat endpoint; production never sets
     * it and no URL can turn it on.
     */
    HUB_LOCAL_MODE?: string;
  }>;

/**
 * Optional Nango custody for Team connections. A Hub with none of the Nango
 * bindings keeps sealed custody and still connects OAuth MCP and OpenAPI.
 */
export function configuredConnectionsCustody(
  env: VeilBindings,
): CustodyAdapter | undefined {
  if (
    !env.NANGO_SERVER_URL ||
    !env.NANGO_API_KEY ||
    !env.NANGO_CONNECTIONS_INTEGRATION_ID
  )
    return undefined;
  try {
    return createNangoCustody({
      serverUrl: env.NANGO_SERVER_URL,
      apiKey: env.NANGO_API_KEY,
      staticIntegrationId: env.NANGO_CONNECTIONS_INTEGRATION_ID,
    });
  } catch {
    throw new VeilError("unavailable");
  }
}

/**
 * The Nango `github-app` integration through which a Computer's git gets its
 * installation token.
 */
export function configuredGitHubAppIntegration(
  env: VeilBindings,
): string | undefined {
  const id = env.NANGO_GITHUB_APP_INTEGRATION_ID;
  return id === undefined || id === "" ? undefined : id;
}

/**
 * GitHub's REST API with a person's own GitHub rights, for a connection. The
 * Hub runs this sign-in, so it returns to the member who began it.
 */
export function configuredGitHubSignIn(
  env: VeilBindings,
): StaticOAuthProvider | undefined {
  const clientId = env.GITHUB_CLIENT_ID?.trim();
  const clientSecret = env.GITHUB_CLIENT_SECRET?.trim();
  return clientId && clientSecret
    ? githubSignInProvider({ clientId, clientSecret })
    : undefined;
}

/** What a Computer's git needs of GitHub: proof of a person's rights, and the App's token. */
export type ComputerGitHub = Readonly<{
  rights: GitHubRights;
  custody: GitHubAppCustody;
  /** Where a person installs the App or adds a repository to it. */
  installUrl: (state: string) => string;
}>;

/** GitHub for a Computer's git; absent when any binding is, so nothing works by halves. */
export function configuredComputerGitHub(
  env: VeilBindings,
  callbackUrl: string | undefined,
): ComputerGitHub | undefined {
  const custody = configuredGitHubAppCustody(env);
  const provider = configuredGitHubSignIn(env);
  const slug = env.GITHUB_APP_SLUG?.trim();
  if (!custody || !provider || !slug || callbackUrl === undefined)
    return undefined;
  return {
    custody,
    rights: createGitHubRights({ provider, callbackUrl }),
    installUrl: (state) => {
      const page = new URL(
        `https://github.com/apps/${encodeURIComponent(slug)}/installations/new`,
      );
      page.searchParams.set("state", state);
      return page.href;
    },
  };
}

/** Nango's hold on GitHub App installations alone; enough to delete one. */
export function configuredGitHubAppCustody(
  env: VeilBindings,
): GitHubAppCustody | undefined {
  const appIntegrationId = configuredGitHubAppIntegration(env);
  if (
    appIntegrationId === undefined ||
    !env.NANGO_SERVER_URL ||
    !env.NANGO_API_KEY
  )
    return undefined;
  try {
    return createGitHubAppCustody({
      serverUrl: env.NANGO_SERVER_URL,
      apiKey: env.NANGO_API_KEY,
      appIntegrationId,
    });
  } catch {
    throw new VeilError("unavailable");
  }
}

/**
 * `veil.fetch` for platform provider keys. The Hub names a route and sends a
 * credential-free request; Veil checks the destination and attaches the key.
 * `fetch` is only the final transport (telemetry, or a test double); `keyed`
 * registers the host's own keyed routes by the bindings they read.
 */
export function configuredProviderEgress<const K extends string = never>(
  env: VeilBindings,
  options: Readonly<{
    fetch?: typeof globalThis.fetch;
    keyed?: Readonly<Record<K, KeyedRoute>>;
  }> = {},
): ProviderEgress<K> {
  return createProviderEgress<K>(env, options);
}

/** The Worker secret is the only custody root for per-trigger signing bytes. */
export function configuredWebhookTriggerSecrets(env: VeilBindings) {
  if (!env.WEBHOOK_TRIGGER_MASTER_KEY) return { kind: "unavailable" as const };
  try {
    return {
      kind: "ready" as const,
      custodian: createWebhookTriggerSecrets(env.WEBHOOK_TRIGGER_MASTER_KEY),
    };
  } catch (cause) {
    return { kind: "unavailable" as const, cause };
  }
}

/** Model API keys use their own integrations; none are required to boot. */
export function configuredModelKeyCustodian(
  env: VeilBindings,
): ModelKeyCustodian {
  if (!env.NANGO_SERVER_URL || !env.NANGO_API_KEY)
    throw new VeilError("unavailable");
  const integrations: Partial<
    Record<"anthropic" | "openai" | "openrouter" | "openai-compatible", string>
  > = {};
  if (env.NANGO_ANTHROPIC_KEY_INTEGRATION_ID)
    integrations.anthropic = env.NANGO_ANTHROPIC_KEY_INTEGRATION_ID;
  if (env.NANGO_OPENAI_KEY_INTEGRATION_ID)
    integrations.openai = env.NANGO_OPENAI_KEY_INTEGRATION_ID;
  if (env.NANGO_OPENROUTER_KEY_INTEGRATION_ID)
    integrations.openrouter = env.NANGO_OPENROUTER_KEY_INTEGRATION_ID;
  if (env.NANGO_OPENAI_COMPATIBLE_KEY_INTEGRATION_ID)
    integrations["openai-compatible"] =
      env.NANGO_OPENAI_COMPATIBLE_KEY_INTEGRATION_ID;
  return createNangoModelKeyCustodian({
    serverUrl: env.NANGO_SERVER_URL,
    apiKey: env.NANGO_API_KEY,
    integrations,
  });
}

/**
 * Model-key grants are sealed under a key derived from the custodian's own
 * Nango credential, so only a holder of custody can issue or open one.
 */
export function configuredModelKeyGrants(env: VeilBindings): ModelKeyGrants {
  if (!env.NANGO_API_KEY) throw new VeilError("unavailable");
  return createModelKeyGrants({ custodySecret: env.NANGO_API_KEY });
}

/** World-seat tokens use their own integration; it is not required to boot. */
export function configuredWorldSeatCustodian(
  env: VeilBindings,
): WorldSeatCustodian {
  if (
    !env.NANGO_SERVER_URL ||
    !env.NANGO_API_KEY ||
    !env.NANGO_WORLD_INTEGRATION_ID
  )
    throw new VeilError("unavailable");
  return createNangoWorldSeatCustodian({
    serverUrl: env.NANGO_SERVER_URL,
    apiKey: env.NANGO_API_KEY,
    integrationId: env.NANGO_WORLD_INTEGRATION_ID,
    allowLocalDev: env.HUB_LOCAL_MODE === "enabled",
  });
}

/** The seat endpoint rule for this host: public HTTPS, or loopback when local. */
export function configuredWorldSeatEndpoint(
  env: VeilBindings,
): (endpoint: string) => string {
  const allowLocalDev = env.HUB_LOCAL_MODE === "enabled";
  return (endpoint) => worldSeatEndpoint(endpoint, { allowLocalDev });
}

/** Final model egress a runner reaches with a delivered grant, never via TeamDO. */
export function configuredModelKeyEgress(
  env: VeilBindings,
  options: Readonly<{
    ownerIsMember: Parameters<typeof createModelKeyEgress>[0]["ownerIsMember"];
  }>,
) {
  return createModelKeyEgress({
    grants: configuredModelKeyGrants(env),
    custodian: () => configuredModelKeyCustodian(env),
    ownerIsMember: options.ownerIsMember,
  });
}

type OpenApiHostConfiguration = {
  -readonly [K in keyof OpenApiDoorOptions]: OpenApiDoorOptions[K];
};

export type OpenApiHostOptions = Readonly<{
  connect: PublicConnect;
  fetch: typeof fetch;
  store: OpenApiCredentialStore;
  networkPolicy?: OpenApiDoorOptions["networkPolicy"];
  oauthProviders?: Readonly<Record<string, OpenApiOAuthProvider>>;
}>;

const previousKeys = Schema.decodeUnknownSync(
  Schema.fromJsonString(Schema.Record(Schema.String, Schema.String)),
);

/**
 * The keyring that seals OpenAPI credentials; only Gatekeeper reads the master
 * key. Retired keys open (and rewrap) existing data keys and never seal.
 */
export function openApiCredentialKeyring(
  env: VeilBindings,
): OpenApiCredentialKeyring | undefined {
  const key = env.OPENAPI_CREDENTIAL_MASTER_KEY;
  if (!key) return undefined;
  const id = env.OPENAPI_CREDENTIAL_KEY_ID ?? "primary";
  const retained = env.OPENAPI_CREDENTIAL_PREVIOUS_KEYS;
  let previous: Readonly<Record<string, string>> = {};
  try {
    if (retained !== undefined) previous = previousKeys(retained);
  } catch {
    // The value is secret material: refuse without echoing the parse error.
    throw new VeilError("unavailable");
  }
  // The active id always names the active key; a retained copy cannot shadow it.
  if (Object.hasOwn(previous, id)) throw new VeilError("unavailable");
  return { activeKeyId: id, keys: { ...previous, [id]: key } };
}

/** Gatekeeper owns the common opaque configuration for both runtime facades. */
function openApiHostConfiguration(
  env: VeilBindings,
  options: OpenApiHostOptions,
): OpenApiDoorOptions {
  const doorOptions: OpenApiHostConfiguration = {
    connect: options.connect,
    resolve: createDnsOverHttpsResolver(options.fetch),
    networkPolicy: options.networkPolicy ?? {},
  };
  if (options.oauthProviders)
    doorOptions.oauthProviders = options.oauthProviders;
  const keys = openApiCredentialKeyring(env);
  if (keys) doorOptions.custody = { keys, store: options.store };
  return doorOptions;
}

/** Anonymous calls need no secret; API-key/bearer calls require configured Veil custody. */
export function configuredOpenApiDoor(
  env: VeilBindings,
  options: OpenApiHostOptions,
) {
  return createOpenApiDoor(openApiHostConfiguration(env, options));
}

/** Owned composition retains canonical Effects; secrets are read only by Gatekeeper. */
export function configuredOpenApiEffects(
  env: VeilBindings,
  options: OpenApiHostOptions,
): OpenApiEffects {
  return createOpenApiEffects(openApiHostConfiguration(env, options));
}
