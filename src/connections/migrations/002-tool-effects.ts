import type { SqlStore } from "../contract.js";

/** Old connections have no trusted read snapshot until an owner lists their tools. */
export function migrateToolEffects(store: SqlStore): void {
  store.transactionSync(() => {
    const { sql } = store;
    const applied = sql
      .exec("SELECT version FROM veil_connection_migrations WHERE version = 2")
      .toArray();
    if (applied.length !== 0) return;
    sql.exec(
      "ALTER TABLE veil_connections ADD COLUMN toolEffects TEXT NOT NULL DEFAULT '{}'",
    );
    sql.exec("INSERT INTO veil_connection_migrations VALUES (2)");
  });
}
