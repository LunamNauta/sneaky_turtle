//! @file db.rs
//! @brief Connection wrapper shared by the UI commands and the network task.

use std::{ path::Path, sync::{ Arc, Mutex, MutexGuard } };

use rusqlite::{ Connection, Transaction };

use super::schema;
use crate::error::AppResult;

/// @brief Cheaply clonable handle to the single SQLite connection.
#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

impl Db {
  /// @brief Opens (and migrates) the database file.
  pub fn open(path: &Path) -> AppResult<Self> {
    let conn = Connection::open(path)?;
    // WAL gives crash safety without blocking readers; foreign keys are off by default in SQLite.
    conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")?;
    schema::migrate(&conn)?;
    Ok(Self(Arc::new(Mutex::new(conn))))
  }

  /// @brief A throw-away database in memory (unit tests).
  #[cfg(test)]
  pub fn open_in_memory() -> AppResult<Self> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    schema::migrate(&conn)?;
    Ok(Self(Arc::new(Mutex::new(conn))))
  }

  fn lock(&self) -> MutexGuard<'_, Connection> {
    // A panic while holding the lock must not brick the app: SQLite state is still consistent.
    self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  /// @brief Runs `f` with the connection.
  /// @warning Do not nest calls and do not `.await` inside `f`.
  pub fn with<R>(&self, f: impl FnOnce(&Connection) -> AppResult<R>) -> AppResult<R> {
    f(&self.lock())
  }

  /// @brief Runs `f` inside a transaction; commits on `Ok`, rolls back on `Err`.
  pub fn with_tx<R>(&self, f: impl FnOnce(&Transaction<'_>) -> AppResult<R>) -> AppResult<R> {
    let mut guard = self.lock();
    let tx = guard.transaction()?;
    let out = f(&tx)?;
    tx.commit()?;
    Ok(out)
  }
}
