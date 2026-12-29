import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import type { PublicEgressPolicy } from "../public-egress-policy.js";

export type ConnectionsRefusal =
  | "invalid_input"
  | "denied"
  /** The grant admits reads only, and this would change something. */
  | "read_only"
  /** Whoever gave this grant may no longer give it; someone else has to. */
  | "grantor_lost_authority"
  | "revoked"
  | "conflict"
  | "unsupported"
  | "too_large"
  | "reconnect_required"
  | "pending"
  | "invalid_response"
  /** The provider's rate limit refused the request; retry later. */
  | "rate_limited"
  | "unavailable"
  /** A changing request was sent, but its result cannot establish whether it ran. */
  | "outcome_unknown"
  | SignInRefusal;

/**
 * Why a service would not let us sign up to it, said for the person adding it.
 * Its own words never travel.
 */
export const signInRefusals = {
  signup_refused:
    "This service refused automatic sign-up. Create an app on its side and enter its client ID, or connect with an API key.",
  signup_unsupported:
    "This service does not accept automatic sign-up. Create an app on its side and enter its client ID, or connect with an API key.",
  signin_unsupported:
    "This service's sign-in is a kind that can't be used from here. Connect with an API key from the service instead.",
  signup_limited:
    "This service is limiting new sign-ups right now. Wait a few minutes and try again.",
  signup_failed:
    "This service failed during sign-up. Try again later, or connect with an API key.",
} as const;
export type SignInRefusal = keyof typeof signInRefusals;
export const isSignInRefusal = (code: string): code is SignInRefusal =>
  Object.hasOwn(signInRefusals, code);

/** Fixed codes only: upstream bodies, URLs and credential bytes never enter errors. */
export class ConnectionsError extends Error {
  override readonly name = "ConnectionsError";
  constructor(
    readonly code: ConnectionsRefusal,
    options?: ErrorOptions,
  ) {
    super(
      code === "outcome_unknown"
        ? "This change may have gone through. Check the connected service before trying it again."
        : code === "read_only"
          ? "This connection is read-only for now"
          : isSignInRefusal(code)
            ? signInRefusals[code]
            : code,
      options,
    );
  }
}

/** How long a sign-in attempt stays open before it expires. */
export const attemptTtlMs = 10 * 60 * 1000;
/** The largest request body a subject's send may carry. */
export const connectionBodyLimit = 256 * 1024;
/** The most a connected service may answer with. */
export const connectionResponseLimit = 4 * 1024 * 1024;
/** How long an MCP server may take to finish one answer. */
export const connectionResponseMs = 60_000;

export const identifier = Schema.String.pipe(
  Schema.check(Schema.isPattern(/^[A-Za-z0-9_.:-]{1,128}$/u)),
);
const headerName = Schema.String.pipe(
  Schema.check(Schema.isPattern(/^[A-Za-z0-9-]{1,64}$/u)),
);
const queryName = Schema.String.pipe(
  Schema.check(Schema.isPattern(/^[A-Za-z0-9_.-]{1,64}$/u)),
);
const version = Schema.Number.pipe(
  Schema.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1)),
);

const placementSchema = Schema.Union([
  Schema.Literal("bearer"),
  /** The sealed value is the complete user:password pair. */
  Schema.Literal("basic"),
  Schema.Struct({ header: headerName }),
  Schema.Struct({ query: queryName }),
]);
export type Placement = typeof placementSchema.Type;

/**
 * How the final request is authorized. For `oauth` the owner may bring its own
 * client (`clientId`, with the client secret as the draft's `secret`); without
 * one the server's dynamic registration is used.
 */
export const credentialSchema = Schema.Union([
  Schema.Struct({ kind: Schema.Literal("none") }),
  Schema.Struct({ kind: Schema.Literal("static"), placement: placementSchema }),
  Schema.Struct({
    kind: Schema.Literal("oauth"),
    scope: Schema.optional(Schema.String),
    clientId: Schema.optional(Schema.String),
    /** An operator-registered REST provider; absent for an MCP server's own sign-in. */
    provider: Schema.optional(Schema.String),
  }),
]);
export type Credential = typeof credentialSchema.Type;

export const destinationsSchema = Schema.Array(
  Schema.Struct({
    host: Schema.String.pipe(
      Schema.check(Schema.isMinLength(1), Schema.isMaxLength(253)),
    ),
    pathPrefix: Schema.optional(
      Schema.String.pipe(Schema.check(Schema.isMaxLength(2048))),
    ),
    methods: Schema.Array(
      Schema.Literals([
        "GET",
        "HEAD",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS",
      ]),
    ).pipe(Schema.check(Schema.isMinLength(1), Schema.isMaxLength(7))),
  }),
).pipe(Schema.check(Schema.isMinLength(1), Schema.isMaxLength(8)));
export type HttpDestinations = typeof destinationsSchema.Type;

/** What the subject can call. The OpenAPI table is decoded by Forage before it is stored. */
const surfaceDraftSchema = Schema.Union([
  Schema.Struct({
    kind: Schema.Literal("http"),
    destinations: destinationsSchema,
  }),
  Schema.Struct({ kind: Schema.Literal("mcp"), url: Schema.String }),
  Schema.Struct({
    kind: Schema.Literal("openapi"),
    baseUrl: Schema.String,
    table: Schema.Array(Schema.Unknown),
  }),
]);
export type SurfaceView =
  | Readonly<{ kind: "http"; destinations: HttpDestinations }>
  | Readonly<{ kind: "mcp"; url: string }>
  | Readonly<{
      kind: "openapi";
      baseUrl: string;
      table: readonly unknown[];
      /** Digest of the decoded operation table. */
      digest: string;
    }>;

export const toolsSchema = Schema.Union([
  Schema.Literal("all"),
  /** Every operation or MCP tool whose stored effect is `read`; unknown is a write. */
  Schema.Struct({ effect: Schema.Literal("read") }),
  Schema.Array(
    Schema.String.pipe(
      Schema.check(Schema.isMinLength(1), Schema.isMaxLength(256)),
    ),
  ).pipe(Schema.check(Schema.isMaxLength(256))),
]);
export type Tools = typeof toolsSchema.Type;

export const draftSchema = Schema.Struct({
  /** Idempotency key: a replay with the same request returns the same connection. */
  requestId: identifier,
  name: Schema.String.pipe(
    Schema.check(Schema.isMinLength(1), Schema.isMaxLength(128)),
  ),
  /** Display text for owners; defaults to the name. */
  label: Schema.optional(
    Schema.String.pipe(
      Schema.check(Schema.isMinLength(1), Schema.isMaxLength(128)),
    ),
  ),
  surface: surfaceDraftSchema,
  credential: credentialSchema,
  secret: Schema.optional(
    Schema.String.pipe(
      Schema.check(Schema.isPattern(/^[\x21-\x7e]{1,16384}$/u)),
    ),
  ),
});
export type ConnectionDraft = typeof draftSchema.Type;
export const subjectSchema = Schema.Struct({
  /** The broker's principal vocabulary; a Composer scoped key is a team-key. */
  kind: Schema.Literals(["agent", "computer", "app", "team-key"]),
  id: identifier,
});
export type ConnectionSubject = typeof subjectSchema.Type;
export const targetSchema = Schema.Struct({
  kind: Schema.Literals(["connection", "secret"]),
  id: identifier,
});
export type ConnectionTarget = typeof targetSchema.Type;
export const connectionCapabilitySchema = Schema.Literals([
  "connector.call",
  "secret.use",
]);
/** The one resource grant model, shared by connector and secret callers. */
export const grantInputSchema = Schema.Struct({
  subject: subjectSchema,
  target: targetSchema,
  capability: connectionCapabilitySchema,
  tools: toolsSchema,
});
export type GrantInput = typeof grantInputSchema.Type;
/** One credential use, as audited; never the value, path or query. */
export const usageEventSchema = Schema.Struct({
  /** The first request a coalesced row records. */
  requestId: identifier,
  connectionId: identifier,
  subject: subjectSchema,
  grantor: Schema.NullOr(identifier),
  /** Only an owner-configured host; an unbound destination is null. */
  host: Schema.NullOr(Schema.String),
  /** Fixed shape only: even the first path segment can contain a credential. */
  pathTemplate: Schema.Literals(["/", "/:segment", "/:segment/…"]),
  pathLength: Schema.Literals(["short", "medium", "long"]),
  method: Schema.Literals([
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
    "OTHER",
  ]),
  outcome: Schema.Literals([
    "placed",
    "refused_destination",
    "refused_grant",
    /** The response echoed the placed value; what reached the caller was masked. */
    "echo_redacted",
    "upstream_status",
  ]),
  status: Schema.NullOr(Schema.Number),
});
export type UsageEvent = typeof usageEventSchema.Type;
/** Identical uses within one minute of `firstAt` share a row and a count. */
export const usageAuditSchema = Schema.Struct({
  ...usageEventSchema.fields,
  firstAt: Schema.Number,
  lastAt: Schema.Number,
  count: Schema.Number.pipe(
    Schema.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(1)),
  ),
});
export type ConnectionUsage = typeof usageAuditSchema.Type;
/** The authorization server's redirect back to the owner. */
export const completeInputSchema = Schema.Struct({
  state: Schema.String.pipe(Schema.check(Schema.isMaxLength(512))),
  code: Schema.String.pipe(Schema.check(Schema.isMaxLength(4096))),
  iss: Schema.optional(
    Schema.String.pipe(Schema.check(Schema.isMaxLength(2048))),
  ),
});
export type CompleteInput = typeof completeInputSchema.Type;
/** Owner edits to a live connection, guarded by the version the owner last saw. */
export const updateInputSchema = Schema.Struct({
  requestId: identifier,
  connectionId: identifier,
  expectedVersion: version,
  label: Schema.optional(
    Schema.String.pipe(
      Schema.check(Schema.isMinLength(1), Schema.isMaxLength(128)),
    ),
  ),
  name: Schema.optional(
    Schema.String.pipe(
      Schema.check(Schema.isMinLength(1), Schema.isMaxLength(128)),
    ),
  ),
  /** Replacement OpenAPI operation table, decoded by Forage. */
  table: Schema.optional(Schema.Array(Schema.Unknown)),
  baseUrl: Schema.optional(Schema.String),
  /**
   * An HTTP secret's new destination rules. Without a new secret they may only
   * narrow the stored rules: a widened binding needs the value re-entered.
   */
  destinations: Schema.optional(destinationsSchema),
  /** Credential swap; `none` and `static` only. */
  credential: Schema.optional(credentialSchema),
  secret: Schema.optional(
    Schema.String.pipe(
      Schema.check(Schema.isPattern(/^[\x21-\x7e]{1,16384}$/u)),
    ),
  ),
});
export type UpdateInput = typeof updateInputSchema.Type;
/** One typed OpenAPI operation call. */
export const callInputSchema = Schema.Struct({
  operation: Schema.String.pipe(Schema.check(Schema.isMaxLength(256))),
  input: Schema.Unknown,
});
export type CallInput = typeof callInputSchema.Type;
export const egressRefSchema = Schema.Struct({
  connectionId: identifier,
  grantVersion: version,
});
export type EgressRef = typeof egressRefSchema.Type;

/** Where custody finds one connection; carries no secret. */
export type CustodyAddress = Readonly<{
  ownerId: string;
  connectionId: string;
  credential: Credential;
}>;
/** What custody reports about one send while its response streams. */
export type CustodyObserver = Readonly<{
  /** The response carried the placed value, at most once per send. */
  echoed: () => void;
}>;
/** Pasted keys an earlier release stored outside this host: read them, or delete them. */
export type HeldKeys = Readonly<{
  read: (locator: string) => Promise<string>;
  remove: (locator: string) => Promise<"deleted" | "absent">;
}>;

/**
 * Owner-side credential custody: ciphertext at rest, named by a locator.
 * Only `inject` ever opens a credential, and it sends the request itself.
 */
export type CustodyAdapter = Readonly<{
  put: (
    address: CustodyAddress,
    secret: string,
  ) => Effect.Effect<string, ConnectionsError>;
  inject: (
    address: CustodyAddress,
    locator: string,
    request: Request,
    observer?: CustodyObserver,
  ) => Effect.Effect<Response, ConnectionsError>;
  remove: (
    address: CustodyAddress,
    locator: string,
  ) => Effect.Effect<"deleted" | "absent", ConnectionsError>;
  /**
   * Release a sealed OAuth bundle to the owner's connections core, which runs
   * the authorization flow and refreshes tokens. Never reaches an Agent.
   */
  open?: (
    address: CustodyAddress,
    locator: string,
  ) => Effect.Effect<string, ConnectionsError>;
}>;
export type SqlValue = string | number | null;
/** The owner's SQLite in Cloudflare `ctx.storage` shape. */
export type SqlStore = Readonly<{
  sql: Readonly<{
    exec: (
      statement: string,
      ...bindings: SqlValue[]
    ) => Readonly<{ toArray: () => readonly unknown[] }>;
  }>;
  transactionSync: <A>(operation: () => A) => A;
}>;

/**
 * A REST provider the operator registered an app with. Such providers publish
 * no metadata the SDK can discover, and many require a pre-registered client,
 * so the host names the endpoints and holds the client. Only the operator's
 * configuration reaches this type; neither an Agent nor an owner supplies one.
 */
export type StaticOAuthProvider = Readonly<{
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  /** Scopes requested when the owner names none. */
  scope?: string;
  client: { client_id: string; client_secret?: string | undefined };
  /** The https origins this provider's API serves; its token goes nowhere else. */
  apiOrigins: readonly string[];
}>;

export type ConnectionsOptions = Readonly<{
  ownerId: string;
  store: SqlStore;
  custody: CustodyAdapter;
  /** Host authority read: may this actor manage connections, or still stand as a grantor? */
  authorize: (actorId: string, purpose: "manage" | "grantor") => boolean;
  /**
   * Asked right before every send, with the grantor who stands behind the
   * grant. The host keeps its own live recheck here (membership, write
   * rights); the core never learns what the host's policy is. It answers
   * false, or throws a {@link ConnectionsError} to name another refusal.
   */
  check?: (
    grantor: string,
    /** Null subject means the managing owner, not a resource grant. */
    grant: Readonly<{
      subject: ConnectionSubject | null;
      target: ConnectionTarget;
      capability: GrantInput["capability"];
      tools: Tools;
    }>,
    operation: Readonly<{
      name: string;
      effect: "read" | "write" | null;
    }> | null,
  ) => Promise<boolean>;
  egressPolicy?: PublicEgressPolicy;
  /**
   * Needed only for `oauth` connections: where the authorization server sends
   * the owner back, and the checked public transport for discovery, token and
   * refresh requests. Custody must also implement `open`.
   */
  oauth?:
    | Readonly<{
        callbackUrl: string;
        fetch: (request: Request) => Promise<Response>;
        /** REST providers the operator registered an app with, by id. */
        providers?: Readonly<Record<string, StaticOAuthProvider>>;
      }>
    | undefined;
  /**
   * `refused`: no Agent writes through a connection, whatever its grant says.
   * For a host that cannot yet put a write in front of a person.
   */
  agentWrites?: "refused" | undefined;
  /**
   * A stored credential could not be deleted. It is tried again later, so a
   * host records this where an alert can see it.
   */
  cleanupFailed?: (
    failure: Readonly<{ connectionId: string; attempts: number }>,
  ) => void;
  clock: () => number;
  ids: () => string;
}>;

/** Secret-free, versioned, and safe to hand to an Agent. */
export type ConnectionProjection = Readonly<{
  revision: number;
  connections: readonly Readonly<{
    connectionId: string;
    name: string;
    surface: SurfaceView;
    tools: Tools;
    /** Granted tools that count as reading, as stored by the owner; never a live advertisement. */
    readTools: readonly string[];
    /** Bumped by every `update`. */
    version: number;
    authorityVersion: number;
    grantVersion: number;
  }>[];
}>;
export type ConnectionView = Readonly<{
  connectionId: string;
  name: string;
  label: string;
  surface: Readonly<{
    kind: "mcp" | "openapi" | "http";
    origin: string;
    url: string;
    digest: string | null;
    destinations?: HttpDestinations;
  }>;
  credentialKind: Credential["kind"];
  /** How the secret is placed; the secret itself never appears. */
  credential: Credential;
  state: "pending" | "active" | "reconnect_required" | "revoked";
  version: number;
  authorityVersion: number;
  grants: readonly Readonly<{
    subject: ConnectionSubject;
    target: ConnectionTarget;
    capability: GrantInput["capability"];
    tools: Tools;
    version: number;
    grantor: string;
  }>[];
}>;

/** The Agent's narrowed capability: only the owner opens the credential. */
export type NarrowFetch = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;
