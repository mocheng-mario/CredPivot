//! Device-local revision of the inputs to sync::capture and its binding.
//! SQLite runs these triggers inside the originating transaction, including for
//! older writers, imports, cascades and other connections.
use crate::{sync, Result};
use rusqlite::{Connection, Transaction, TransactionBehavior};

pub const RECEIPT_KEY: &str = "verified_idle_v1";

pub(crate) fn install(conn: &Connection) -> Result<()> {
    let tables = sync::TABLES.iter().copied().chain(["sync_tombstones", "sync_state"]);
    let mut triggers = Vec::new();
    for table in tables {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            let condition = match (table, event) {
                ("sync_state", "INSERT") => " WHEN NEW.key != 'verified_idle_v1'",
                ("sync_state", "DELETE") => " WHEN OLD.key != 'verified_idle_v1'",
                ("sync_state", "UPDATE") => " WHEN OLD.key != 'verified_idle_v1' OR NEW.key != 'verified_idle_v1'",
                _ => "",
            };
            // All identifiers come from the fixed capture whitelist above.
            let name = format!("cp_revision_{table}_{event}");
            let sql = format!("CREATE TRIGGER {name} AFTER {event} ON {table}{condition} BEGIN UPDATE sync_local_revision SET revision=randomblob(32) WHERE id=1; END");
            triggers.push((name, sql));
        }
    }
    let present = |db: &Connection| -> Result<bool> {
        let mut query = db.prepare("SELECT name,sql FROM sqlite_schema WHERE type='trigger' AND name GLOB 'cp_revision_*'")?;
        let rows = query.query_map([], |r| Ok((r.get(0)?,r.get(1)?)))?
            .collect::<rusqlite::Result<std::collections::BTreeMap<String,String>>>()?;
        Ok(triggers.iter().all(|(name,sql)| rows.get(name) == Some(sql))
            && current(db).is_ok())
    };
    if present(conn)? { return Ok(()); }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    if !present(&tx)? {
        tx.execute_batch("CREATE TABLE IF NOT EXISTS sync_local_revision (id INTEGER PRIMARY KEY CHECK(id=1), revision BLOB NOT NULL CHECK(typeof(revision)='blob' AND length(revision)=32))")?;
        tx.execute("INSERT OR REPLACE INTO sync_local_revision VALUES(1,randomblob(32))", [])?;
        tx.execute("DELETE FROM sync_state WHERE key=?1", [RECEIPT_KEY])?;
        for (name, sql) in triggers {
            tx.execute_batch(&format!("DROP TRIGGER IF EXISTS {name}; {sql};"))?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Random revisions distinguish two independent edits made from the same backup.
pub fn current(conn: &Connection) -> Result<[u8; 32]> {
    Ok(conn.query_row("SELECT revision FROM sync_local_revision WHERE id=1", [], |r| r.get(0))?)
}
