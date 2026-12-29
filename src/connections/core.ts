import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { assertPublicHostName } from "../model-key-network.js";
import { createPublicEgressPolicy } from "../public-egress-policy.js";
import {
  ConnectionsError,
  attemptTtlMs,
  callInputSchema,
  completeInputSchema,
  draftSchema,
  egressRefSchema,
  grantInputSchema,
  subjectSchema,
  targetSchema,
  connectionCapabilitySchema,
  usageEventSchema,
  identifier,
  toolsSchema,
  connectionResponseMs,
  type CallInput,
  type ConnectionDraft,
  type Tools,
  type UpdateInput,
  type GrantInput,
  type ConnectionProjection,
  type ConnectionView,
  type ConnectionsOptions,
  type CustodyAddress,
  type CustodyObserver,
  type EgressRef,
  type NarrowFetch,
  type ConnectionSubject,
  type ConnectionTarget,
  type ConnectionUsage,
  type UsageEvent,
  type HttpDestinations,
  type SurfaceView,
} from "./contract.js";
import { admitRequest, validateDestinations } from "./egress.js";
import {
  admits,
  boundedText,
  decodeTable,
  operationOutput,
  operationRequest,
} from "./openapi.js";
import type { OpenApiOperation } from "@fungi.computer/forage/openapi";
import { createCleanup } from "./cleanup.js";
import {
  attemptRow,
  connectionRow,
  count,
  decode,
  io,
  json,
  registryRow,
  sync,
  type ConnectionRow,
} from "./internal.js";
import { createOAuthFlow, type OAuthStore } from "./oauth-flow.js";
import { listMcpTools } from "./discover.js";
import { migrateToolEffects } from "./migrations/002-tool-effects.js";
import { migrateConfirmedReads } from "./migrations/003-confirmed-reads.js";
import { boundedResponse } from "./response.js";
import { migrateSubjectGrants } from "./migrations/001-subject-grants.js";

const grantRow = Schema.Struct({
  target: json(targetSchema),
  subject: json(subjectSchema),
  capability: connectionCapabilitySchema,
  tools: json(toolsSchema),
  grantor: identifier,
  version: Schema.Number,
  active: Schema.Literals([0, 1]),
});
const receiptRow = Schema.Struct({
  fingerprint: Schema.String,
  result: json(
    Schema.Struct({
      connectionId: identifier,
      authorizeUrl: Schema.optional(Schema.String),
      attemptId: Schema.optional(Schema.String),
      version: Schema.optional(Schema.Number),
    }),
  ),
});

/** How one send's answer is bounded, known only once the request is MCP. */
type AnswerLimit = { apply?: (response: Response) => Response };

/** One owner's connections: attempts, connections, grants, receipts and cleanup in its SQLite. */
export function createConnections(options: ConnectionsOptions) {
  const ownerId = decode(identifier, options.ownerId);
  const { sql } = options.store;
  // A Durable Object's storage must be called as a method, never detached.
  const transactionSync = <A>(body: () => A) =>
    options.store.transactionSync(body);
  const policy = createPublicEgressPolicy(options.egressPolicy);
  /** Whether this subject's sends may only read. The owner's own never are. */
  const onlyReads = (subject: ConnectionSubject | null) =>
    options.agentWrites === "refused" && subject?.kind === "agent";
  migrateSubjectGrants(options.store);
  sql.exec(`
    CREATE TABLE IF NOT EXISTS veil_connection_attempts (
      state TEXT PRIMARY KEY, connectionId TEXT NOT NULL, actor TEXT NOT NULL,
      status TEXT NOT NULL, expiresAt INTEGER NOT NULL,
      pkceVerifierSealed TEXT, issuer TEXT) STRICT;
    CREATE TABLE IF NOT EXISTS veil_connections (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, surface TEXT NOT NULL, credential TEXT NOT NULL,
      locator TEXT, state TEXT NOT NULL, authorityVersion INTEGER NOT NULL,
      version INTEGER NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS veil_connection_receipts (
      requestId TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, result TEXT NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS veil_connection_usage (
      sequence INTEGER PRIMARY KEY AUTOINCREMENT, connectionId TEXT NOT NULL,
      coalesceKey TEXT NOT NULL, firstAt INTEGER NOT NULL, lastAt INTEGER NOT NULL,
      uses INTEGER NOT NULL, protected INTEGER NOT NULL, record TEXT NOT NULL) STRICT;
    CREATE INDEX IF NOT EXISTS veil_connection_usage_resource ON veil_connection_usage(connectionId, sequence);
    CREATE INDEX IF NOT EXISTS veil_connection_usage_coalesce ON veil_connection_usage(coalesceKey, firstAt);
    CREATE INDEX IF NOT EXISTS veil_connection_usage_age ON veil_connection_usage(protected, lastAt, sequence);
    CREATE TABLE IF NOT EXISTS veil_connection_cleanup (
      id INTEGER PRIMARY KEY AUTOINCREMENT, connectionId TEXT NOT NULL, locator TEXT NOT NULL,
      credential TEXT NOT NULL, attempts INTEGER NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS veil_oauth_clients (
      issuer TEXT PRIMARY KEY, locator TEXT NOT NULL) STRICT;
    CREATE TABLE IF NOT EXISTS veil_connection_epoch (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL) STRICT;
    INSERT OR IGNORE INTO veil_connection_epoch VALUES (1, 1);`);

  migrateToolEffects(options.store);
  migrateConfirmedReads(options.store);

  const rows = <S extends Schema.Decoder<unknown>>(
    schema: S,
    statement: string,
    ...bindings: (string | number | null)[]
  ) =>
    sql
      .exec(statement, ...bindings)
      .toArray()
      .map((row) => decode(schema, row));
  const bump = () =>
    sql.exec("UPDATE veil_connection_epoch SET revision = revision + 1");
  const authorize = (actor: string, purpose: "manage" | "grantor") => {
    decode(identifier, actor);
    if (!options.authorize(actor, purpose))
      throw new ConnectionsError("denied");
  };
  /**
   * What each tool counts as: reading only while the server labels it so and
   * an admin confirmed it. Everything else is a write.
   */
  const effectsOf = (
    row: ConnectionRow,
  ): Readonly<Record<string, "read" | "write">> =>
    Object.fromEntries(
      Object.entries(row.toolEffects).map(([name, label]) => [
        name,
        label === "read" && row.confirmedReads.includes(name)
          ? "read"
          : "write",
      ]),
    );
  const connection = (id: string): ConnectionRow => {
    const row = rows(
      connectionRow,
      "SELECT * FROM veil_connections WHERE id = ?",
      id,
    )[0];
    if (!row) throw new ConnectionsError("denied");
    return row;
  };
  /** The origins a named provider's credential may reach, or nothing when this host does not hold it. */
  const providerOrigins = (provider: string) =>
    options.oauth?.providers?.[provider]?.apiOrigins;
  const assertProviderOrigin = (
    credential: ConnectionRow["credential"],
    target: string,
    refusal: "invalid_input" | "denied",
  ) => {
    if (credential.kind !== "oauth" || credential.provider === undefined)
      return;
    const origins = providerOrigins(credential.provider);
    // A provider this host no longer holds must be connected again.
    if (origins === undefined) throw new ConnectionsError("reconnect_required");
    if (!origins.includes(new URL(target).origin))
      throw new ConnectionsError(refusal);
  };
  /** One live connection per binding name, so an Agent's module name is unambiguous. */
  const assertNameFree = (name: string, exceptId: string | null) => {
    const taken = rows(
      count,
      "SELECT COUNT(*) AS n FROM veil_connections WHERE name = ? AND state != 'revoked' AND id != ?",
      name,
      exceptId ?? "",
    )[0];
    if (taken === undefined || taken.n > 0)
      throw new ConnectionsError("conflict");
  };
  const targetOf = (row: ConnectionRow): ConnectionTarget => ({
    kind: row.surface.kind === "http" ? "secret" : "connection",
    id: row.id,
  });
  const subjectKey = (subject: ConnectionSubject) =>
    JSON.stringify(decode(subjectSchema, subject));
  const targetKey = (target: ConnectionTarget) =>
    JSON.stringify(decode(targetSchema, target));
  const grant = (id: string, subject: ConnectionSubject) =>
    rows(
      grantRow,
      "SELECT * FROM veil_connection_grants WHERE target = ? AND subject = ? AND capability = ?",
      targetKey(targetOf(connection(id))),
      subjectKey(subject),
      connection(id).surface.kind === "http" ? "secret.use" : "connector.call",
    )[0];
  const address = (row: ConnectionRow): CustodyAddress => ({
    ownerId,
    connectionId: row.id,
    credential: row.credential,
  });
  /**
   * Usage audit policy (CTO ADR #1008): 90-day retention, identical uses
   * within one minute coalesced, at most 250,000 rows per owner pruned oldest
   * first. A refusal younger than the retention is never pruned, so young
   * refusals may hold an owner above the cap until they age out. A use whose
   * row cannot be written is refused: nothing is sent unaudited.
   */
  const auditRetentionMs = 90 * 24 * 60 * 60 * 1_000;
  const auditCoalesceMs = 60_000;
  const auditOwnerRowLimit = 250_000;
  /** Private response ceiling for one listing, newest rows first kept. */
  const auditListLimit = 1_000;
  // Private work bound, not a change to the retention or owner row cap.
  const auditCompactionLimit = 1_024;
  const auditStoredRow = Schema.Struct({
    sequence: Schema.Number,
    connectionId: Schema.String,
    coalesceKey: Schema.String,
    firstAt: Schema.Number,
    lastAt: Schema.Number,
    uses: Schema.Number,
    protected: Schema.Literals([0, 1]),
    record: Schema.String,
  });
  // Called only inside the audit reader/writer's transaction. Both protection
  // classes use the existing (protected, lastAt, sequence) index range.
  const expireAudit = (now: number) => {
    const cutoff = now - auditRetentionMs;
    const expired =
      rows(
        count,
        "SELECT COUNT(*) AS n FROM (SELECT sequence FROM veil_connection_usage WHERE protected IN (0, 1) AND lastAt <= ? LIMIT ?)",
        cutoff,
        auditCompactionLimit + 1,
      )[0]?.n ?? 0;
    if (expired === 0) return;
    if (expired > auditCompactionLimit) {
      const retained = rows(
        auditStoredRow,
        "SELECT * FROM veil_connection_usage WHERE protected IN (0, 1) AND lastAt > ? LIMIT ?",
        cutoff,
        auditCompactionLimit + 1,
      );
      if (retained.length <= auditCompactionLimit) {
        // A dormant owner can age out an entire indexed history at once.
        // SQLite's no-WHERE DELETE clears the B-trees without deleting each
        // expired row through every index. Retain at most the private bound;
        // restore every stored field and sequence before the transaction ends.
        // An insert failure rolls back the clear, including the live history.
        sql.exec("DELETE FROM veil_connection_usage");
        for (const row of retained)
          sql.exec(
            "INSERT INTO veil_connection_usage (sequence, connectionId, coalesceKey, firstAt, lastAt, uses, protected, record) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            row.sequence,
            row.connectionId,
            row.coalesceKey,
            row.firstAt,
            row.lastAt,
            row.uses,
            row.protected,
            row.record,
          );
        return;
      }
    }
    sql.exec(
      "DELETE FROM veil_connection_usage WHERE protected IN (0, 1) AND lastAt <= ?",
      cutoff,
    );
  };
  const auditRows = () =>
    rows(count, "SELECT COUNT(*) AS n FROM veil_connection_usage")[0]?.n ?? 0;
  const writeAudit = (event: UsageEvent) => {
    transactionSync(() => {
      const now = options.clock();
      const stored = decode(usageEventSchema, event);
      // Identical uses differ only by request; the row keeps the first one's.
      const key = JSON.stringify({ ...stored, requestId: null });
      expireAudit(now);
      const coalesced = sql
        .exec(
          "UPDATE veil_connection_usage SET lastAt = ?, uses = uses + 1 WHERE sequence = (SELECT sequence FROM veil_connection_usage WHERE coalesceKey = ? AND firstAt > ? ORDER BY sequence DESC LIMIT 1) RETURNING sequence",
          now,
          key,
          now - auditCoalesceMs,
        )
        .toArray();
      if (coalesced.length !== 0) return;
      const excess = auditRows() - auditOwnerRowLimit + 1;
      // After expiry every remaining refusal is younger than the retention.
      if (excess > 0)
        sql.exec(
          "DELETE FROM veil_connection_usage WHERE sequence IN (SELECT sequence FROM veil_connection_usage WHERE protected = 0 ORDER BY lastAt, sequence LIMIT ?)",
          excess,
        );
      sql.exec(
        "INSERT INTO veil_connection_usage (connectionId, coalesceKey, firstAt, lastAt, uses, protected, record) VALUES (?, ?, ?, ?, 1, ?, ?)",
        stored.connectionId,
        key,
        now,
        now,
        stored.outcome === "refused_destination" ||
          stored.outcome === "refused_grant" ||
          stored.outcome === "echo_redacted"
          ? 1
          : 0,
        JSON.stringify(stored),
      );
    });
  };
  const auditRow = Schema.Struct({
    record: json(usageEventSchema),
    firstAt: Schema.Number,
    lastAt: Schema.Number,
    uses: Schema.Number,
  });
  const audit = (actor: string, connectionId: string) =>
    sync(() =>
      transactionSync(() => {
        authorize(actor, "manage");
        decode(identifier, connectionId);
        expireAudit(options.clock());
        return rows(
          auditRow,
          "SELECT record, firstAt, lastAt, uses FROM (SELECT * FROM veil_connection_usage WHERE connectionId = ? ORDER BY sequence DESC LIMIT ?) ORDER BY sequence",
          connectionId,
          auditListLimit,
        ).map((row): ConnectionUsage => ({
          ...row.record,
          firstAt: row.firstAt,
          lastAt: row.lastAt,
          count: row.uses,
        }));
      }),
    );

  /** The first bound host stands for an HTTP secret where one origin is needed. */
  const firstHost = (destinations: HttpDestinations) => {
    const host = destinations[0]?.host;
    if (host === undefined) throw new ConnectionsError("invalid_input");
    return host;
  };

  /** The surface URL must be public https with nothing the owner did not choose to send. */
  const publicUrl = (value: string) => {
    if (!URL.canParse(value)) throw new ConnectionsError("invalid_input");
    const url = new URL(value);
    if (
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      url.search ||
      url.hash
    )
      throw new ConnectionsError("invalid_input");
    try {
      assertPublicHostName(url.hostname);
      policy.destination(url);
    } catch (cause) {
      throw new ConnectionsError("denied", { cause });
    }
    return url.href;
  };

  const {
    cleanupPending,
    nextCleanupAt,
    sweep,
    enqueueLocator,
    enqueueCleanup,
    markReconnect,
    markRecovered,
    retireAttempt,
  } = createCleanup({
    ownerId,
    custody: options.custody,
    clock: options.clock,
    sql,
    transactionSync,
    rows,
    bump,
    failed: options.cleanupFailed,
  });

  const fingerprint = (draft: ConnectionDraft) =>
    JSON.stringify([
      draft.name,
      draft.label ?? null,
      draft.surface.kind,
      draft.surface.kind === "http"
        ? draft.surface.destinations
        : "url" in draft.surface
          ? draft.surface.url
          : draft.surface.baseUrl,
      draft.credential,
      draft.secret !== undefined,
    ]);

  const begin = (actor: string, input: ConnectionDraft) =>
    Effect.gen(function* () {
      const draft = yield* sync(() => {
        authorize(actor, "manage");
        const parsed = decode(draftSchema, input);
        if (parsed.surface.kind === "http") {
          if (parsed.credential.kind !== "static")
            throw new ConnectionsError("invalid_input");
          validateDestinations(parsed.surface.destinations);
        }
        const wantsSecret =
          parsed.credential.kind === "static"
            ? "required"
            : parsed.credential.kind === "oauth"
              ? "client"
              : "never";
        if (
          (wantsSecret === "required" && parsed.secret === undefined) ||
          (wantsSecret === "never" && parsed.secret !== undefined) ||
          (parsed.credential.kind === "oauth" &&
            // An MCP server signs in at itself; a REST connection through a
            // provider the operator registered, with the operator's client.
            (parsed.credential.provider === undefined
              ? parsed.surface.kind !== "mcp" ||
                (parsed.secret !== undefined &&
                  parsed.credential.clientId === undefined)
              : parsed.secret !== undefined ||
                parsed.credential.clientId !== undefined ||
                options.oauth?.providers?.[parsed.credential.provider] ===
                  undefined ||
                parsed.surface.kind !== "openapi"))
        )
          throw new ConnectionsError("invalid_input");
        return parsed;
      });
      const replay = yield* sync(() => {
        const receipt = rows(
          receiptRow,
          "SELECT fingerprint, result FROM veil_connection_receipts WHERE requestId = ?",
          draft.requestId,
        )[0];
        if (!receipt) return null;
        if (receipt.fingerprint !== fingerprint(draft))
          throw new ConnectionsError("conflict");
        return receipt.result;
      });
      if (replay !== null)
        return {
          connectionId: replay.connectionId,
          authorizeUrl: replay.authorizeUrl ?? null,
          attemptId: replay.attemptId ?? null,
        };
      yield* sync(() => {
        assertNameFree(draft.name, null);
      });
      const endpoint = yield* sync(() =>
        publicUrl(
          draft.surface.kind === "http"
            ? `https://${firstHost(draft.surface.destinations)}/`
            : draft.surface.kind === "openapi"
              ? draft.surface.baseUrl
              : draft.surface.url,
        ),
      );
      // A provider's credential is sent only to the origins its operator declared.
      yield* sync(() => {
        assertProviderOrigin(draft.credential, endpoint, "invalid_input");
      });
      const surface = draft.surface;
      const decoded =
        surface.kind === "openapi"
          ? yield* io(() => decodeTable(surface.table))
          : null;
      if (draft.credential.kind === "oauth") {
        const table =
          decoded === null
            ? null
            : { table: decoded.operations, digest: decoded.digest };
        return yield* oauthFlow.begin(
          actor,
          draft,
          draft.credential,
          endpoint,
          fingerprint(draft),
          table,
        );
      }
      const connectionId = options.ids();
      const state = options.ids();
      yield* sync(() => {
        decode(identifier, connectionId);
        sql.exec(
          "INSERT INTO veil_connection_attempts (state, connectionId, actor, status, expiresAt) VALUES (?, ?, ?, 'pending', ?)",
          state,
          connectionId,
          actor,
          options.clock() + attemptTtlMs,
        );
      });
      const addr = { ownerId, connectionId, credential: draft.credential };
      const locator =
        draft.secret === undefined
          ? null
          : yield* options.custody.put(addr, draft.secret);
      const storedSurface: ConnectionRow["surface"] = {
        kind: draft.surface.kind,
        url: endpoint,
        table: decoded?.operations ?? null,
        digest: decoded?.digest ?? null,
        label: draft.label ?? draft.name,
      };
      const stored: ConnectionRow = {
        toolEffects: {},
        confirmedReads: [],
        id: connectionId,
        name: draft.name,
        credential: draft.credential,
        locator,
        state: "active",
        authorityVersion: 1,
        version: 1,
        surface:
          draft.surface.kind === "http"
            ? { ...storedSurface, destinations: draft.surface.destinations }
            : storedSurface,
      };
      return yield* sync(() =>
        transactionSync(() => {
          authorize(actor, "manage");
          assertNameFree(stored.name, null);
          const attempt = rows(
            count,
            "SELECT COUNT(*) AS n FROM veil_connection_attempts WHERE state = ? AND status = 'pending' AND expiresAt > ?",
            state,
            options.clock(),
          )[0];
          if (attempt?.n !== 1) throw new ConnectionsError("denied");
          sql.exec(
            "INSERT INTO veil_connections (id, name, surface, credential, locator, state, authorityVersion, version) VALUES (?, ?, ?, ?, ?, 'active', 1, 1)",
            stored.id,
            stored.name,
            JSON.stringify(stored.surface),
            JSON.stringify(stored.credential),
            stored.locator,
          );
          sql.exec(
            "UPDATE veil_connection_attempts SET status = 'completed' WHERE state = ?",
            state,
          );
          sql.exec(
            "INSERT INTO veil_connection_receipts VALUES (?, ?, ?)",
            draft.requestId,
            fingerprint(draft),
            JSON.stringify({ connectionId }),
          );
          bump();
          return { connectionId, authorizeUrl: null, attemptId: null };
        }),
      ).pipe(
        Effect.tapError(() =>
          sync(() => {
            enqueueCleanup(stored);
          }),
        ),
      );
    });

  const oauthStore: OAuthStore = {
    connection,
    recordPending: (input) => {
      transactionSync(() => {
        authorize(input.actor, "manage");
        const stored = input.connection;
        assertNameFree(stored.name, null);
        sql.exec(
          "INSERT INTO veil_connections (id, name, surface, credential, locator, state, authorityVersion, version) VALUES (?, ?, ?, ?, NULL, 'pending', 1, 1)",
          stored.id,
          stored.name,
          JSON.stringify(stored.surface),
          JSON.stringify(stored.credential),
        );
        sql.exec(
          "INSERT INTO veil_connection_attempts VALUES (?, ?, ?, 'pending', ?, ?, ?)",
          input.state,
          stored.id,
          input.actor,
          options.clock() + attemptTtlMs,
          input.attemptLocator,
          input.issuer,
        );
        sql.exec(
          "INSERT INTO veil_connection_receipts VALUES (?, ?, ?)",
          input.requestId,
          input.fingerprint,
          JSON.stringify({
            connectionId: stored.id,
            authorizeUrl: input.authorizeUrl,
            attemptId: input.state,
          }),
        );
        bump();
      });
    },
    claim: (actor, input) =>
      transactionSync(() => {
        authorize(actor, "manage");
        const wanted = decode(completeInputSchema, input);
        if (!wanted.state.startsWith(`${ownerId}.`))
          throw new ConnectionsError("denied");
        const attempt = rows(
          attemptRow,
          "SELECT * FROM veil_connection_attempts WHERE state = ?",
          wanted.state,
        )[0];
        if (
          attempt?.status !== "pending" ||
          attempt.actor !== actor ||
          attempt.pkceVerifierSealed === null
        )
          throw new ConnectionsError("denied");
        if (attempt.expiresAt <= options.clock()) {
          retireAttempt(attempt, "expired");
          return { attempt, wanted, expired: true };
        }
        sql.exec(
          "UPDATE veil_connection_attempts SET status = 'consumed' WHERE state = ?",
          attempt.state,
        );
        return { attempt, wanted, expired: false };
      }),
    fail: (attempt) => {
      transactionSync(() => {
        retireAttempt(attempt, "failed");
      });
    },
    activate: (row, attempt, locator) =>
      transactionSync(() => {
        const current = connection(row.id);
        if (current.state !== "pending") return false;
        sql.exec(
          "UPDATE veil_connections SET state = 'active', locator = ?, authorityVersion = authorityVersion + 1 WHERE id = ?",
          locator,
          row.id,
        );
        sql.exec(
          "UPDATE veil_connection_attempts SET status = 'completed', pkceVerifierSealed = NULL WHERE state = ?",
          attempt.state,
        );
        if (attempt.pkceVerifierSealed !== null)
          enqueueLocator(row.id, attempt.pkceVerifierSealed, row.credential);
        bump();
        return true;
      }),
    discard: (connectionId, locator, credential) => {
      transactionSync(() => {
        enqueueLocator(connectionId, locator, credential);
      });
    },
    swap: (row, held, locator) =>
      transactionSync(() => {
        const current = connection(row.id);
        if (current.state !== "active" || current.locator !== held)
          return current.state;
        sql.exec(
          "UPDATE veil_connections SET locator = ? WHERE id = ?",
          locator,
          row.id,
        );
        enqueueLocator(row.id, held, row.credential);
        return "applied";
      }),
    clientLocator: (issuer) =>
      rows(
        registryRow,
        "SELECT locator FROM veil_oauth_clients WHERE issuer = ?",
        issuer,
      )[0]?.locator,
    saveClientLocator: (issuer, locator) => {
      transactionSync(() => {
        const old = rows(
          registryRow,
          "SELECT locator FROM veil_oauth_clients WHERE issuer = ?",
          issuer,
        )[0];
        sql.exec(
          "INSERT OR REPLACE INTO veil_oauth_clients VALUES (?, ?)",
          issuer,
          locator,
        );
        if (old !== undefined)
          enqueueLocator("oauth-clients", old.locator, { kind: "oauth" });
      });
    },
  };
  const oauthFlow = createOAuthFlow({
    ownerId,
    custody: options.custody,
    oauth: options.oauth,
    clock: options.clock,
    ids: options.ids,
    policy,
    store: oauthStore,
    sweep,
  });

  const grantTo = (
    actor: string,
    input: GrantInput,
    mode: "replace" | "initial" = "replace",
  ) =>
    sync(() =>
      transactionSync(() => {
        authorize(actor, "manage");
        const wanted = decode(grantInputSchema, input);
        const row = connection(wanted.target.id);
        if (
          wanted.target.kind !== targetOf(row).kind ||
          wanted.capability !==
            (row.surface.kind === "http" ? "secret.use" : "connector.call") ||
          (row.surface.kind === "http" && wanted.tools !== "all") ||
          (row.surface.kind !== "http" && wanted.subject.kind !== "agent")
        )
          throw new ConnectionsError("invalid_input");
        // The Vault adds no App power until that is decided (ADR adr-vault-v1).
        if (wanted.capability === "secret.use" && wanted.subject.kind === "app")
          throw new ConnectionsError("unsupported");
        if (row.state === "revoked") throw new ConnectionsError("revoked");
        if (
          Array.isArray(wanted.tools) &&
          row.surface.kind !== "mcp" &&
          wanted.tools.length === 0
        )
          throw new ConnectionsError("invalid_input");
        if (
          wanted.capability === "connector.call" &&
          wanted.tools === "all" &&
          onlyReads(wanted.subject)
        )
          throw new ConnectionsError("read_only");
        const tools = JSON.stringify(wanted.tools);
        const existing = grant(wanted.target.id, wanted.subject);
        // Creation retries may reuse a live grant, never restore an ungrant.
        if (mode === "initial" && existing?.active === 0)
          throw new ConnectionsError("denied");
        // Another member granting the same access takes over as its grantor.
        if (
          existing?.active === 1 &&
          existing.grantor === actor &&
          JSON.stringify(existing.tools) === tools
        )
          return { grantVersion: existing.version };
        const next = (existing?.version ?? 0) + 1;
        sql.exec(
          `INSERT INTO veil_connection_grants VALUES (?, ?, ?, ?, ?, ?, 1)
           ON CONFLICT (target, subject, capability) DO UPDATE SET tools = excluded.tools, grantor = excluded.grantor, version = excluded.version, active = 1`,
          targetKey(wanted.target),
          subjectKey(wanted.subject),
          wanted.capability,
          tools,
          actor,
          next,
        );
        bump();
        return { grantVersion: next };
      }),
    );

  /**
   * A read grant on an MCP server rests on the effects its tools declare, so
   * they are listed (as the owner) before the grant is written.
   */
  const grantListed = (
    actor: string,
    input: GrantInput,
    mode: "replace" | "initial" = "replace",
  ) =>
    Effect.gen(function* () {
      const unlisted = yield* sync(() => {
        authorize(actor, "manage");
        const wanted = decode(grantInputSchema, input);
        if (wanted.tools === "all" || Array.isArray(wanted.tools)) return null;
        const row = connection(wanted.target.id);
        return row.surface.kind === "mcp" &&
          row.state === "active" &&
          Object.keys(row.toolEffects).length === 0
          ? row.id
          : null;
      });
      if (unlisted !== null) yield* tools(actor, unlisted);
      return yield* grantTo(actor, input, mode);
    });

  const ungrant = (actor: string, input: Omit<GrantInput, "tools">) =>
    sync(() => {
      transactionSync(() => {
        authorize(actor, "manage");
        const wanted = decode(
          Schema.Struct({
            target: targetSchema,
            subject: subjectSchema,
            capability: connectionCapabilitySchema,
          }),
          input,
        );
        const existing = grant(wanted.target.id, wanted.subject);
        if (
          existing?.capability !== wanted.capability ||
          existing.target.kind !== wanted.target.kind
        )
          return;
        if (existing.active !== 1) return;
        sql.exec(
          "UPDATE veil_connection_grants SET active = 0, version = version + 1 WHERE target = ? AND subject = ? AND capability = ?",
          targetKey(wanted.target),
          subjectKey(wanted.subject),
          wanted.capability,
        );
        bump();
      });
    });

  const revoke = (actor: string, input: { connectionId: string }) =>
    Effect.gen(function* () {
      yield* sync(() => {
        transactionSync(() => {
          authorize(actor, "manage");
          const row = connection(decode(identifier, input.connectionId));
          if (row.state === "revoked") return;
          for (const attempt of rows(
            attemptRow,
            "SELECT * FROM veil_connection_attempts WHERE connectionId = ? AND status IN ('pending', 'consumed')",
            row.id,
          ))
            retireAttempt(attempt, "revoked");
          sql.exec(
            "UPDATE veil_connections SET state = 'revoked', locator = NULL, authorityVersion = authorityVersion + 1 WHERE id = ?",
            row.id,
          );
          sql.exec(
            "UPDATE veil_connection_grants SET active = 0, version = version + 1 WHERE target = ? AND active = 1",
            targetKey(targetOf(row)),
          );
          enqueueCleanup(row);
          bump();
        });
      });
      yield* sweep();
    });

  const projection = (subject: ConnectionSubject) =>
    Effect.gen(function* () {
      const stored = yield* sync(() => {
        const key = subjectKey(subject);
        const revision =
          rows(
            Schema.Struct({ revision: Schema.Number }),
            "SELECT revision FROM veil_connection_epoch",
          )[0]?.revision ?? 1;
        const granted = rows(
          grantRow,
          "SELECT * FROM veil_connection_grants WHERE subject = ? AND active = 1",
          key,
        );
        return {
          revision,
          granted: granted
            .map((g) => ({ g, row: connection(g.target.id) }))
            .filter(({ row }) => sendable(row)),
        };
      });
      const connections = [];
      for (const { g, row } of stored.granted) {
        let readTools: readonly string[] =
          row.surface.kind === "mcp"
            ? Object.entries(effectsOf(row))
                .filter(
                  ([name, effect]) =>
                    effect === "read" && admits(g.tools, { name, effect }),
                )
                .map(([name]) => name)
            : [];
        let surface: SurfaceView = { kind: "mcp", url: row.surface.url };
        let offered = g.tools;
        if (row.surface.kind === "http") {
          if (row.surface.destinations === undefined)
            return yield* Effect.fail(new ConnectionsError("invalid_input"));
          surface = { kind: "http", destinations: row.surface.destinations };
        }
        if (row.surface.kind === "openapi") {
          const decoded = yield* io(() => decodeTable(row.surface.table));
          if (onlyReads(subject))
            offered = Array.isArray(g.tools)
              ? decoded.operations
                  .filter(
                    (operation) =>
                      operation.effect === "read" && admits(g.tools, operation),
                  )
                  .map((operation) => operation.name)
              : { effect: "read" };
          readTools = decoded.operations
            .filter(
              (operation) =>
                operation.effect === "read" && admits(g.tools, operation),
            )
            .map((operation) => operation.name);
          surface = {
            kind: "openapi",
            baseUrl: row.surface.url,
            table: decoded.operations,
            digest: decoded.digest,
          };
        }
        connections.push({
          connectionId: row.id,
          name: row.name,
          surface,
          tools: offered,
          readTools,
          version: row.version,
          authorityVersion: row.authorityVersion,
          grantVersion: g.version,
        });
      }
      return {
        revision: stored.revision,
        connections,
      } satisfies ConnectionProjection;
    });

  const list = (actor: string) =>
    sync(() => {
      authorize(actor, "manage");
      return rows(
        connectionRow,
        "SELECT * FROM veil_connections ORDER BY id",
      ).map((row): ConnectionView => {
        const surface: ConnectionView["surface"] = {
          kind: row.surface.kind,
          origin: new URL(row.surface.url).origin,
          url: row.surface.url,
          digest: row.surface.digest ?? null,
        };
        return {
          connectionId: row.id,
          name: row.name,
          label: row.surface.label ?? row.name,
          surface:
            row.surface.destinations === undefined
              ? surface
              : { ...surface, destinations: row.surface.destinations },
          credentialKind: row.credential.kind,
          credential: row.credential,
          state: row.state,
          version: row.version,
          authorityVersion: row.authorityVersion,
          grants: rows(
            grantRow,
            "SELECT * FROM veil_connection_grants WHERE target = ? AND active = 1",
            targetKey(targetOf(row)),
          ).map((g) => ({
            subject: g.subject,
            target: g.target,
            capability: g.capability,
            tools: g.tools,
            version: g.version,
            grantor: g.grantor,
          })),
        };
      });
    });

  /** One admitted send: whose grant stands behind it, or null for the owner itself. */
  type Admission = Readonly<{
    row: ConnectionRow;
    tools: Tools;
    grantor: string;
    subject: ConnectionSubject | null;
  }>;
  /**
   * A pasted credential marked for reconnecting is asked for again at each
   * call: its custodian answers for it every time, so one wrong mark never
   * ends the connection. A lost sign-in needs its person.
   */
  const sendable = (row: ConnectionRow) =>
    row.state === "active" ||
    (row.state === "reconnect_required" && row.credential.kind === "static");
  /** The grant, the connection and the grantor must all still stand. */
  const admitted = (subject: ConnectionSubject, ref: EgressRef): Admission => {
    decode(subjectSchema, subject);
    const row = connection(ref.connectionId);
    const held = grant(ref.connectionId, subject);
    if (
      row.state === "revoked" ||
      held?.active !== 1 ||
      held.version !== ref.grantVersion
    )
      throw new ConnectionsError("revoked");
    if (row.state === "pending") throw new ConnectionsError("pending");
    if (!sendable(row)) throw new ConnectionsError("reconnect_required");
    authorize(held.grantor, "grantor");
    return {
      row,
      tools: held.tools,
      grantor: held.grantor,
      subject: held.subject,
    };
  };

  /**
   * One request through every gate: the grant, the host's last live check, the
   * credential at the owner, and the grant again on the way back.
   */
  const deliver = (
    admit: () => ReturnType<typeof admitted>,
    prepare: (
      row: ConnectionRow,
      tools: Tools,
      subject: ConnectionSubject | null,
    ) => Effect.Effect<
      Readonly<{
        request: Request;
        operation: Readonly<{
          name: string;
          effect: "read" | "write" | null;
        }> | null;
      }>,
      ConnectionsError
    >,
    beforeSend?: () => void,
    observer?: CustodyObserver,
  ) =>
    Effect.gen(function* () {
      const { row, tools, grantor, subject } = yield* sync(admit);
      const { request, operation } = yield* prepare(row, tools, subject);
      const verdict = options.check;
      if (
        verdict !== undefined &&
        !(yield* io(() =>
          verdict(
            grantor,
            {
              subject,
              target: targetOf(row),
              capability:
                row.surface.kind === "http" ? "secret.use" : "connector.call",
              tools,
            },
            operation,
          ),
        ))
      )
        return yield* Effect.fail(new ConnectionsError("denied"));
      yield* sync(admit);
      yield* sync(() => {
        assertProviderOrigin(row.credential, request.url, "denied");
      });
      if (row.locator === null && row.credential.kind === "static")
        return yield* Effect.fail(new ConnectionsError("denied"));
      if (beforeSend !== undefined) yield* sync(beforeSend);
      const response = yield* (
        row.credential.kind === "oauth"
          ? oauthFlow.send(row, request, observer)
          : options.custody.inject(
              address(row),
              row.locator ?? "",
              request,
              observer,
            )
      ).pipe(
        Effect.tapError((error) =>
          error.code === "reconnect_required" && row.state === "active"
            ? sync(() => {
                markReconnect(row.id);
              })
            : Effect.void,
        ),
      );
      // A refusal can be the custodian's own words, so only a success clears it.
      if (row.state === "reconnect_required" && response.ok)
        yield* sync(() => {
          markRecovered(row.id);
        });
      const stillCurrent = yield* sync(admit).pipe(Effect.result);
      if (
        stillCurrent._tag === "Failure" ||
        response.redirected ||
        (response.status >= 300 && response.status < 400)
      ) {
        yield* io(() => response.body?.cancel() ?? Promise.resolve());
        return yield* Effect.fail(
          stillCurrent._tag === "Failure"
            ? stillCurrent.failure
            : new ConnectionsError("invalid_response"),
        );
      }
      return response;
    });

  /**
   * One use of a connection's credential as the audit records it: the bound
   * host, a fixed path shape and the method. Never the value, path or query.
   */
  const observeUse = (
    usage: Readonly<{ subject: ConnectionSubject; ref: EgressRef }>,
    targetUrl: URL | null,
    method: string,
  ): UsageEvent => {
    const row = connection(usage.ref.connectionId);
    const subject = decode(subjectSchema, usage.subject);
    const host =
      row.surface.kind === "http"
        ? (row.surface.destinations?.find(
            (rule) => rule.host === targetUrl?.hostname,
          )?.host ?? null)
        : // A Connection's one owner-configured origin is its only host.
          new URL(row.surface.url).hostname === targetUrl?.hostname
          ? targetUrl.hostname
          : null;
    const path = targetUrl?.pathname ?? "/";
    const knownMethod = [
      "GET",
      "HEAD",
      "POST",
      "PUT",
      "PATCH",
      "DELETE",
      "OPTIONS",
    ].includes(method.toUpperCase())
      ? method.toUpperCase()
      : "OTHER";
    return decode(usageEventSchema, {
      requestId: options.ids(),
      connectionId: row.id,
      subject,
      grantor: grant(row.id, subject)?.grantor ?? null,
      host,
      pathTemplate:
        path === "/"
          ? "/"
          : path.slice(1).includes("/")
            ? "/:segment/…"
            : "/:segment",
      pathLength:
        path.length < 64 ? "short" : path.length < 256 ? "medium" : "long",
      method: knownMethod,
      outcome: "placed",
      status: null,
    });
  };

  const fetchThrough = (
    admit: () => ReturnType<typeof admitted>,
    target: Parameters<NarrowFetch>[0],
    init: Parameters<NarrowFetch>[1],
    usage?: Readonly<{ subject: ConnectionSubject; ref: EgressRef }>,
  ) =>
    Effect.runPromise(
      Effect.gen(function* () {
        let phase: "grant" | "destination" | "upstream" = "grant";
        let status: number | null = null;
        // Set for an MCP request: its answer must finish inside this.
        const limit: AnswerLimit = {};
        const observed =
          usage === undefined
            ? null
            : yield* sync(() =>
                observeUse(
                  usage,
                  URL.parse(
                    target instanceof Request ? target.url : String(target),
                  ),
                  init?.method ??
                    (target instanceof Request ? target.method : "GET"),
                ),
              );
        // An unwritable audit refuses the use: nothing is sent unaudited.
        const auditState = { failed: false };
        const record = (outcome: UsageEvent["outcome"]) => {
          if (observed === null) return;
          try {
            writeAudit({ ...observed, outcome, status });
          } catch (cause) {
            auditState.failed = true;
            throw cause;
          }
        };
        const result = yield* deliver(
          admit,
          (row, tools, subject) => {
            phase = "destination";
            const { kind, url } = row.surface;
            return kind === "openapi"
              ? // Its operations, schemas and effects are enforced by `call` alone.
                Effect.fail(new ConnectionsError("denied"))
              : io(async () => {
                  let request: Request;
                  try {
                    request = new Request(target, init);
                  } catch {
                    throw new ConnectionsError("denied");
                  }
                  const admittedRequest = await admitRequest(
                    kind === "http"
                      ? { kind, destinations: row.surface.destinations ?? [] }
                      : {
                          kind,
                          url,
                          effects: async () =>
                            effectsOf(
                              await Effect.runPromise(relisted(admit, row)),
                            ),
                          readOnly: onlyReads(subject),
                        },
                    tools,
                    request,
                    policy,
                  );
                  phase = "grant";
                  if (kind !== "mcp") return admittedRequest;
                  const deadline = new AbortController();
                  const timer = setTimeout(() => {
                    deadline.abort();
                  }, connectionResponseMs);
                  limit.apply = (answer) =>
                    boundedResponse(answer, deadline.signal, () => {
                      clearTimeout(timer);
                    });
                  return new Request(admittedRequest, {
                    signal: AbortSignal.any([
                      admittedRequest.signal,
                      deadline.signal,
                    ]),
                  });
                }).pipe(
                  Effect.map((request) => ({ request, operation: null })),
                );
          },
          () => {
            record("placed");
            phase = "upstream";
          },
          {
            echoed: () => {
              record("echo_redacted");
            },
          },
        ).pipe(Effect.result);
        if (result._tag === "Failure") {
          if (auditState.failed) return yield* Effect.fail(result.failure);
          yield* sync(() => {
            // After placement only an upstream answer is upstream_status; a
            // revoke seen on the way back or a custodian failure is a denied
            // use, which the ADR protects from pruning.
            record(
              phase === "destination"
                ? "refused_destination"
                : phase === "upstream" &&
                    result.failure.code === "invalid_response"
                  ? "upstream_status"
                  : "refused_grant",
            );
          });
          return yield* Effect.fail(result.failure);
        }
        const response = result.success;
        status = response.status;
        const audited = yield* sync(() => {
          record("upstream_status");
        }).pipe(Effect.result);
        if (audited._tag === "Failure") {
          yield* io(() => response.body?.cancel() ?? Promise.resolve());
          return yield* Effect.fail(audited.failure);
        }
        return limit.apply?.(response) ?? response;
      }),
    );
  const egress = (
    subject: ConnectionSubject,
    input: EgressRef,
  ): NarrowFetch => {
    const ref = decode(egressRefSchema, input);
    return (target, init) =>
      fetchThrough(() => admitted(subject, ref), target, init, {
        subject,
        ref,
      });
  };

  /** A typed OpenAPI operation: built from the stored table, checked against its stored schemas. */
  const callThrough = (
    admit: () => ReturnType<typeof admitted>,
    raw: CallInput,
    usage?: Readonly<{ subject: ConnectionSubject; ref: EgressRef }>,
  ) =>
    Effect.gen(function* () {
      const wanted = yield* sync(() => decode(callInputSchema, raw));
      let chosen: OpenApiOperation | undefined;
      // The same audit as egress: an unwritable row refuses the call.
      let phase: "grant" | "destination" | "upstream" = "grant";
      let status: number | null = null;
      let built: Request | null = null;
      let observed: UsageEvent | null = null;
      const auditState = { failed: false };
      const record = (outcome: UsageEvent["outcome"]) => {
        if (usage === undefined) return;
        try {
          observed ??= observeUse(
            usage,
            built === null ? null : new URL(built.url),
            built?.method ?? "GET",
          );
          writeAudit({ ...observed, outcome, status });
        } catch (cause) {
          auditState.failed = true;
          throw cause;
        }
      };
      const delivered = yield* deliver(
        admit,
        (row, tools, subject) =>
          Effect.gen(function* () {
            if (row.surface.kind !== "openapi")
              return yield* Effect.fail(new ConnectionsError("unsupported"));
            const table = yield* io(() => decodeTable(row.surface.table));
            chosen = table.operations.find(
              (candidate) => candidate.name === wanted.operation,
            );
            if (chosen === undefined)
              return yield* Effect.fail(new ConnectionsError("denied"));
            if (
              !admits(tools, chosen) ||
              (chosen.effect === "write" && onlyReads(subject))
            )
              return yield* Effect.fail(
                new ConnectionsError(
                  onlyReads(subject) ||
                    (tools !== "all" && !Array.isArray(tools))
                    ? "read_only"
                    : "denied",
                ),
              );
            const picked = chosen;
            const request = yield* io(() =>
              operationRequest(row.surface.url, picked, wanted.input),
            );
            built = request;
            phase = "destination";
            const admittedRequest = yield* io(() =>
              admitRequest(
                { kind: "openapi", url: row.surface.url },
                "all",
                request,
                policy,
              ),
            );
            phase = "grant";
            return {
              request: admittedRequest,
              operation: { name: picked.name, effect: picked.effect },
            };
          }),
        () => {
          record("placed");
          phase = "upstream";
        },
      ).pipe(Effect.result);
      if (delivered._tag === "Failure") {
        const failure = delivered.failure;
        if (auditState.failed) return yield* Effect.fail(failure);
        yield* sync(() => {
          record(
            phase === "destination"
              ? "refused_destination"
              : phase === "upstream" && failure.code === "invalid_response"
                ? "upstream_status"
                : "refused_grant",
          );
        });
        return yield* Effect.fail(failure);
      }
      const response = delivered.success;
      status = response.status;
      const audited = yield* sync(() => {
        record("upstream_status");
      }).pipe(Effect.result);
      if (audited._tag === "Failure") {
        yield* io(() => response.body?.cancel() ?? Promise.resolve());
        return yield* Effect.fail(audited.failure);
      }
      const operation = chosen;
      if (operation === undefined)
        return yield* Effect.fail(new ConnectionsError("denied"));
      const text = yield* io(() => boundedText(response));
      // A grant ended while the body streamed: nothing read may be returned.
      yield* sync(admit);
      if (!response.ok)
        return yield* Effect.fail(new ConnectionsError("invalid_response"));
      return yield* io(() => operationOutput(operation, text));
    });

  const call = (
    subject: ConnectionSubject,
    input: EgressRef,
    raw: CallInput,
  ) => {
    const ref = decode(egressRefSchema, input);
    return callThrough(() => admitted(subject, ref), raw, { subject, ref });
  };

  /** The owner as sender: no Agent grant, and a version they last saw, when they name one. */
  const ownerAdmit = (
    actor: string,
    connectionId: string,
    expectedVersion: number | null,
  ) => {
    authorize(actor, "manage");
    const row = connection(connectionId);
    if (row.state === "revoked") throw new ConnectionsError("revoked");
    if (expectedVersion !== null && row.version !== expectedVersion)
      throw new ConnectionsError("conflict");
    if (!sendable(row)) throw new ConnectionsError("pending");
    return {
      row,
      tools: "all" as const,
      grantor: actor,
      subject: null,
    };
  };
  const ownerCall = (
    actor: string,
    at: Readonly<{ connectionId: string; expectedVersion: number }>,
    raw: CallInput,
  ) =>
    callThrough(
      () => ownerAdmit(actor, at.connectionId, at.expectedVersion),
      raw,
    );
  /** The owner's own raw fetch to one connection, through the same gates. */
  const ownerFetch =
    (actor: string, connectionId: string): NarrowFetch =>
    (target, init) =>
      fetchThrough(() => ownerAdmit(actor, connectionId, null), target, init);
  /**
   * Store what an MCP server says of its tools now. A confirmation lasts only
   * while its tool is listed and labelled as reading.
   */
  const recordListing = (
    listedFrom: ConnectionRow,
    listed: Awaited<ReturnType<typeof listMcpTools>>,
    announce: boolean,
  ) =>
    transactionSync(() => {
      const current = connection(listedFrom.id);
      // Discovery is asynchronous: do not publish a result after authority changed.
      if (
        !sendable(current) ||
        current.authorityVersion !== listedFrom.authorityVersion ||
        current.version !== listedFrom.version
      )
        throw new ConnectionsError("revoked");
      const labels = Object.fromEntries(
        listed.map((tool) => [tool.name, tool.effect]),
      );
      const confirmed = current.confirmedReads.filter(
        (name) => Object.hasOwn(labels, name) && labels[name] === "read",
      );
      const changed =
        JSON.stringify(labels) !== JSON.stringify(current.toolEffects) ||
        confirmed.length !== current.confirmedReads.length;
      if (changed)
        sql.exec(
          "UPDATE veil_connections SET toolEffects = ?, confirmedReads = ? WHERE id = ?",
          JSON.stringify(labels),
          JSON.stringify(confirmed),
          listedFrom.id,
        );
      if (changed || announce) bump();
      return connection(listedFrom.id);
    });
  /**
   * The server is asked again before an Agent's read is sent, so a label it
   * withdrew or a tool it changed stops counting at once.
   */
  const relisted = (
    admit: () => ReturnType<typeof admitted>,
    row: ConnectionRow,
  ) =>
    Effect.gen(function* () {
      const listed = yield* io(() =>
        listMcpTools(row.surface.url, (target, init) =>
          fetchThrough(admit, target, init),
        ),
      );
      return yield* sync(() => recordListing(row, listed, false));
    });
  /** The tools an MCP connection offers, listed by its owner. */
  const tools = (actor: string, connectionId: string) =>
    Effect.gen(function* () {
      const row = yield* sync(() => {
        authorize(actor, "manage");
        return connection(connectionId);
      });
      if (row.surface.kind !== "mcp")
        return yield* Effect.fail(new ConnectionsError("unsupported"));
      const listed = yield* io(() =>
        listMcpTools(row.surface.url, ownerFetch(actor, connectionId)),
      );
      yield* sync(() => {
        authorize(actor, "manage");
        recordListing(row, listed, true);
      });
      return listed.map((tool) => tool.name);
    });

  /** Each tool with the server's label and whether an admin confirmed it. */
  const toolReview = (actor: string, connectionId: string) =>
    Effect.gen(function* () {
      const names = yield* tools(actor, connectionId);
      return yield* sync(() => {
        const row = connection(connectionId);
        const effects = effectsOf(row);
        return names.map((name) => ({
          name,
          suggested: row.toolEffects[name] ?? ("write" as const),
          confirmed: effects[name] === "read",
        }));
      });
    });

  /**
   * An admin says which tools count as reading. Only a tool the server labels
   * as reading can be confirmed, as the server lists it now.
   */
  const confirmReads = (
    actor: string,
    connectionId: string,
    names: readonly string[],
  ) =>
    Effect.gen(function* () {
      yield* tools(actor, connectionId);
      yield* sync(() => {
        transactionSync(() => {
          authorize(actor, "manage");
          const row = connection(connectionId);
          if (names.some((name) => row.toolEffects[name] !== "read"))
            throw new ConnectionsError("invalid_input");
          sql.exec(
            "UPDATE veil_connections SET confirmedReads = ? WHERE id = ?",
            JSON.stringify([...new Set(names)]),
            connectionId,
          );
          bump();
        });
      });
    });

  /** Owner-side effect authority. Missing names and unlisted MCP tools are writes. */
  const effectOf = (connectionId: string, toolName: string) =>
    Effect.gen(function* () {
      const row = yield* sync(() => connection(connectionId));
      if (row.surface.kind === "mcp") {
        const effects = effectsOf(row);
        return Object.hasOwn(effects, toolName) && effects[toolName] === "read"
          ? ("read" as const)
          : ("write" as const);
      }
      if (row.surface.kind === "openapi") {
        const decoded = yield* io(() => decodeTable(row.surface.table));
        return (
          decoded.operations.find((operation) => operation.name === toolName)
            ?.effect ?? "write"
        );
      }
      return "write" as const;
    });

  /** The decoded operations of one OpenAPI connection, for its owner. */
  const operations = (actor: string, id: string) =>
    Effect.gen(function* () {
      const row = yield* sync(() => {
        authorize(actor, "manage");
        return connection(id);
      });
      if (row.surface.kind !== "openapi")
        return yield* Effect.fail(new ConnectionsError("unsupported"));
      return yield* io(() => decodeTable(row.surface.table));
    });

  // Owner edits load on first use, outside the Worker's eager startup graph.
  const update = (actor: string, input: UpdateInput) =>
    Effect.gen(function* () {
      const perform = yield* io(async () => {
        const { createUpdate } = await import("./update.js");
        return createUpdate({
          ownerId,
          custody: options.custody,
          store: {
            authorize: (actor) => {
              authorize(actor, "manage");
            },
            connection,
            receipt: (requestId) => {
              const found = rows(
                receiptRow,
                "SELECT fingerprint, result FROM veil_connection_receipts WHERE requestId = ?",
                requestId,
              )[0];
              return found === undefined
                ? null
                : {
                    stamp: found.fingerprint,
                    connectionId: found.result.connectionId,
                    version: found.result.version ?? 0,
                  };
            },
            checkName: assertNameFree,
            publicUrl,
            commit: ({ actor, update: input, stamp, row, ...next }) =>
              transactionSync(() => {
                authorize(actor, "manage");
                const current = connection(row.id);
                if (
                  current.version !== input.expectedVersion ||
                  current.state !== row.state
                )
                  throw new ConnectionsError("conflict");
                if (input.name !== undefined)
                  assertNameFree(input.name, row.id);
                const version = current.version + 1;
                sql.exec(
                  "UPDATE veil_connections SET name = ?, surface = ?, credential = ?, locator = ?, version = ?, authorityVersion = authorityVersion + 1 WHERE id = ?",
                  input.name ?? current.name,
                  JSON.stringify({
                    ...current.surface,
                    url: next.baseUrl,
                    table: next.table,
                    digest: next.digest,
                    destinations: next.destinations,
                    label: input.label ?? current.surface.label ?? current.name,
                  }),
                  JSON.stringify(next.credential),
                  next.locator,
                  version,
                  row.id,
                );
                // Another address is another server: nothing confirmed carries over.
                if (current.surface.url !== next.baseUrl)
                  sql.exec(
                    "UPDATE veil_connections SET toolEffects = '{}', confirmedReads = '[]' WHERE id = ?",
                    row.id,
                  );
                if (input.secret !== undefined && row.locator !== null)
                  enqueueLocator(row.id, row.locator, row.credential);
                sql.exec(
                  "INSERT INTO veil_connection_receipts VALUES (?, ?, ?)",
                  input.requestId,
                  stamp,
                  JSON.stringify({ connectionId: row.id, version }),
                );
                bump();
                return { connectionId: row.id, version };
              }),
            discard: (connectionId, locator, credential) => {
              enqueueLocator(connectionId, locator, credential);
            },
          },
        });
      });
      return yield* perform(actor, input);
    });

  return {
    begin,
    complete: oauthFlow.complete,
    grant: grantListed,
    ungrant,
    revoke,
    projection,
    list,
    audit,
    egress,
    call,
    ownerCall,
    tools,
    toolReview,
    confirmReads,
    effectOf,
    operations,
    update,
    sweep,
    cleanupPending,
    nextCleanupAt,
  };
}
