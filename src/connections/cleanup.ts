import * as Effect from "effect/Effect";
import type * as Schema from "effect/Schema";
import type { ConnectionsOptions } from "./contract.js";
import {
  attemptRow,
  cleanupRow,
  connectionRow,
  count,
  sync,
  type AttemptRow,
  type ConnectionRow,
} from "./internal.js";

const retryBaseMs = 60_000;
const retryMaxMs = 6 * 60 * 60 * 1000;

/** The cleanup outbox, attempt retirement and reconnect marking over the owner's SQLite. */
export function createCleanup(deps: {
  ownerId: string;
  custody: ConnectionsOptions["custody"];
  clock: () => number;
  sql: ConnectionsOptions["store"]["sql"];
  transactionSync: <A>(body: () => A) => A;
  rows: <S extends Schema.Decoder<unknown>>(
    schema: S,
    statement: string,
    ...bindings: (string | number | null)[]
  ) => S["Type"][];
  bump: () => void;
  failed: ConnectionsOptions["cleanupFailed"];
}) {
  const { sql, rows, bump, transactionSync } = deps;
  /** Credentials still waiting to be deleted. */
  const cleanupPending = () =>
    rows(count, "SELECT COUNT(*) AS n FROM veil_connection_cleanup")[0]?.n ?? 0;
  /** When the next deletion is due, or null with none waiting. */
  const nextCleanupAt = () =>
    rows(
      cleanupRow,
      "SELECT * FROM veil_connection_cleanup ORDER BY retryAt LIMIT 1",
    )[0]?.retryAt ?? null;
  /**
   * Whether a live connection still uses this locator. An earlier release's
   * rotation could queue the deletion of the very key it had just written.
   */
  const inUse = (locator: string) =>
    (rows(
      count,
      "SELECT COUNT(*) AS n FROM veil_connections WHERE locator = ? AND state != 'revoked'",
      locator,
    )[0]?.n ?? 0) > 0;
  const retire = (id: number) => {
    sql.exec("DELETE FROM veil_connection_cleanup WHERE id = ?", id);
  };
  /** Deletes what is due; `everything` also what is still backing off. */
  const sweep = ({ everything = false } = {}) =>
    Effect.gen(function* () {
      yield* sync(expireAttempts);
      const due = yield* sync(() =>
        rows(
          cleanupRow,
          "SELECT * FROM veil_connection_cleanup WHERE retryAt <= ?",
          everything ? Number.MAX_SAFE_INTEGER : deps.clock(),
        ),
      );
      for (const job of due) {
        // Retired unsent: deleting it would break that connection.
        if (yield* sync(() => inUse(job.locator))) {
          yield* sync(() => {
            retire(job.id);
          });
          continue;
        }
        const outcome = yield* deps.custody
          .remove(
            {
              ownerId: deps.ownerId,
              connectionId: job.connectionId,
              credential: job.credential,
            },
            job.locator,
          )
          .pipe(Effect.result);
        yield* sync(() => {
          if (outcome._tag === "Success") retire(job.id);
          else {
            // Never given up: a secret somebody removed has to go.
            const attempts = job.attempts + 1;
            sql.exec(
              "UPDATE veil_connection_cleanup SET attempts = ?, retryAt = ? WHERE id = ?",
              attempts,
              deps.clock() +
                Math.min(retryMaxMs, retryBaseMs * 2 ** job.attempts),
              job.id,
            );
            deps.failed?.({ connectionId: job.connectionId, attempts });
          }
        });
      }
    });
  const enqueueLocator = (
    connectionId: string,
    locator: string,
    credential: ConnectionRow["credential"],
  ) => {
    sql.exec(
      "INSERT INTO veil_connection_cleanup (connectionId, locator, credential, attempts) VALUES (?, ?, ?, 0)",
      connectionId,
      locator,
      JSON.stringify(credential),
    );
  };
  const enqueueCleanup = (row: ConnectionRow) => {
    if (row.locator !== null)
      enqueueLocator(row.id, row.locator, row.credential);
  };
  const markReconnect = (id: string) => {
    sql.exec(
      "UPDATE veil_connections SET state = 'reconnect_required', authorityVersion = authorityVersion + 1 WHERE id = ? AND state = 'active'",
      id,
    );
    bump();
  };
  /** The custodian used the credential again: whoever held the connection keeps it. */
  const markRecovered = (id: string) => {
    sql.exec(
      "UPDATE veil_connections SET state = 'active' WHERE id = ? AND state = 'reconnect_required'",
      id,
    );
    bump();
  };
  /** An attempt ends: its sealed verifier goes to cleanup and a still-pending connection is withdrawn. */
  const retireAttempt = (attempt: AttemptRow, status: string) => {
    sql.exec(
      "UPDATE veil_connection_attempts SET status = ?, pkceVerifierSealed = NULL WHERE state = ?",
      status,
      attempt.state,
    );
    const row = rows(
      connectionRow,
      "SELECT * FROM veil_connections WHERE id = ?",
      attempt.connectionId,
    )[0];
    if (row === undefined) return;
    if (attempt.pkceVerifierSealed !== null)
      enqueueLocator(row.id, attempt.pkceVerifierSealed, row.credential);
    if (row.state === "pending") {
      sql.exec(
        "UPDATE veil_connections SET state = 'revoked', authorityVersion = authorityVersion + 1 WHERE id = ?",
        row.id,
      );
      bump();
    }
  };
  const expireAttempts = () => {
    transactionSync(() => {
      for (const attempt of rows(
        attemptRow,
        "SELECT * FROM veil_connection_attempts WHERE status IN ('pending', 'consumed') AND expiresAt <= ?",
        deps.clock(),
      ))
        retireAttempt(attempt, "expired");
    });
  };

  return {
    cleanupPending,
    nextCleanupAt,
    sweep,
    enqueueLocator,
    enqueueCleanup,
    markReconnect,
    markRecovered,
    retireAttempt,
  };
}
