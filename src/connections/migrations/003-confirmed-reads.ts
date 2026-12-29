import type { SqlStore } from "../contract.js";

/**
 * Which MCP tools an admin confirmed as reading (none, until one does), and
 * when a credential deletion that failed is tried next.
 */
export function migrateConfirmedReads(store: SqlStore): void {
  store.transactionSync(() => {
    const { sql } = store;
    const applied = sql
      .exec("SELECT version FROM veil_connection_migrations WHERE version = 3")
      .toArray();
    if (applied.length !== 0) return;
    sql.exec(
      "ALTER TABLE veil_connections ADD COLUMN confirmedReads TEXT NOT NULL DEFAULT '[]'",
    );
    sql.exec(
      "ALTER TABLE veil_connection_cleanup ADD COLUMN retryAt INTEGER NOT NULL DEFAULT 0",
    );
    sql.exec("INSERT INTO veil_connection_migrations VALUES (3)");
  });
}
