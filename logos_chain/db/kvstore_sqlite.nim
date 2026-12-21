# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Key-value store backend over one SQLite database file.
## All calls are synchronous. One connection holds the file for its life.

{.push raises: [], gcsafe.}

import
  results,
  sqlite3_abi,
  ./kvstore

type
  Stmt {.pure.} = enum
    Get
    Put
    Del
    Begin
    Commit
    Rollback

  SqliteKvStore = ref object of RootObj
    conn: ptr sqlite3
    stmts: array[Stmt, ptr sqlite3_stmt]

const
  StmtSql: array[Stmt, string] = [
    "SELECT value FROM kv WHERE key = ?1;",
    "INSERT OR REPLACE INTO kv (key, value) VALUES (?1, ?2);",
    "DELETE FROM kv WHERE key = ?1;",
    "BEGIN;",
    "COMMIT;",
    "ROLLBACK;",
  ]
  # A rowid table. A value can have 2 MiB, which is too large for a
  # `WITHOUT ROWID` table.
  CreateTableSql =
    "CREATE TABLE IF NOT EXISTS kv (key BLOB PRIMARY KEY, value BLOB NOT NULL);"

proc errorText(conn: ptr sqlite3, step: string): string =
  step & ": " & $sqlite3_errmsg(conn)

proc prepare(
    conn: ptr sqlite3, sql: cstring, step: string): KvResult[ptr sqlite3_stmt] =
  var stmt: ptr sqlite3_stmt
  if sqlite3_prepare_v2(conn, sql, -1, addr stmt, nil) != SQLITE_OK:
    return err(conn.errorText(step))
  ok(stmt)

proc exec(conn: ptr sqlite3, sql: cstring, step: string): KvResult[void] =
  ## Runs a statement that is used one time and drops its rows.
  if sqlite3_exec(conn, sql, nil, nil, nil) != SQLITE_OK:
    return err(conn.errorText(step))
  ok()

proc setWalMode(conn: ptr sqlite3): KvResult[void] =
  const step = "journal_mode"
  let
    stmt = ?conn.prepare("PRAGMA journal_mode = WAL;", step)
    res =
      if sqlite3_step(stmt) != SQLITE_ROW:
        KvResult[void].err(conn.errorText(step))
      else:
        # A file system with no WAL support keeps a different mode.
        let mode = $sqlite3_column_text(stmt, 0)
        if mode == "wal":
          KvResult[void].ok()
        else:
          KvResult[void].err(step & ": the database has the mode '" & mode & "'")
  discard sqlite3_finalize(stmt)
  res

proc release(db: SqliteKvStore): KvResult[void] =
  ## Finalizes each statement and closes the connection.
  var res = KvResult[void].ok()
  for stmt in db.stmts.mitems:
    if sqlite3_finalize(stmt) != SQLITE_OK and res.isOk:
      res = err(db.conn.errorText("finalize"))
    stmt = nil
  if sqlite3_close(db.conn) != SQLITE_OK and res.isOk:
    res = err(db.conn.errorText("close"))
  db.conn = nil
  res

proc setup(db: SqliteKvStore): KvResult[void] =
  # The exclusive lock comes first. The connection takes it at its first read
  # and keeps it until the close. A second connection on the same file then
  # fails in the `journal_mode` pragma, which reads the file.
  ?db.conn.exec("PRAGMA locking_mode = EXCLUSIVE;", "locking_mode")
  ?db.conn.setWalMode()
  # With WAL, a power loss can lose the last batches. It cannot leave a batch
  # half applied.
  ?db.conn.exec("PRAGMA synchronous = NORMAL;", "synchronous")
  ?db.conn.exec(cstring(CreateTableSql), "create table")
  for s in Stmt:
    db.stmts[s] = ?db.conn.prepare(cstring(StmtSql[s]), "prepare")
  ok()

proc bindBlob(stmt: ptr sqlite3_stmt, index: cint, data: openArray[byte]): cint =
  # `SQLITE_STATIC`: SQLite makes no copy. The caller resets the statement
  # before `data` goes out of scope.
  sqlite3_bind_blob(stmt, index, unsafeAddr data[0], cint(data.len), SQLITE_STATIC)

proc resetStmt(stmt: ptr sqlite3_stmt) =
  # Without the clear, the statement keeps a pointer to memory that the
  # caller frees.
  discard sqlite3_reset(stmt)
  discard sqlite3_clear_bindings(stmt)

proc stepAndReset(
    db: SqliteKvStore, s: Stmt, bindCode = SQLITE_OK): KvResult[void] =
  ## Steps the statement `s` when its binds were successful, then resets it.
  let
    stmt = db.stmts[s]
    res =
      if bindCode == SQLITE_OK and sqlite3_step(stmt) == SQLITE_DONE:
        KvResult[void].ok()
      else:
        KvResult[void].err(db.conn.errorText($s))
  stmt.resetStmt()
  res

proc readValue(db: SqliteKvStore, key: openArray[byte]): KvResult[Opt[seq[byte]]] =
  let stmt = db.stmts[Stmt.Get]
  if stmt.bindBlob(1, key) != SQLITE_OK:
    return err(db.conn.errorText($Stmt.Get))
  let code = sqlite3_step(stmt)
  if code == SQLITE_DONE:
    return ok(Opt.none(seq[byte]))
  if code != SQLITE_ROW:
    return err(db.conn.errorText($Stmt.Get))
  # The row is valid only until the reset. Thus the value is a copy.
  let
    data = cast[ptr UncheckedArray[byte]](sqlite3_column_blob(stmt, 0))
    size = int(sqlite3_column_bytes(stmt, 0))
  ok(Opt.some(@(data.toOpenArray(0, size - 1))))

proc sqliteGet(
    db: RootRef, key: openArray[byte]): KvResult[Opt[seq[byte]]] =
  let
    sdb = SqliteKvStore(db)
    res = sdb.readValue(key)
  sdb.stmts[Stmt.Get].resetStmt()
  res

proc applyAndCommit(db: SqliteKvStore, batch: WriteBatch): KvResult[void] =
  for op in batch.ops:
    case op.kind
    of WriteOpKind.Put:
      let stmt = db.stmts[Stmt.Put]
      var bindCode = stmt.bindBlob(1, op.key)
      if bindCode == SQLITE_OK:
        bindCode = stmt.bindBlob(2, op.value)
      ?db.stepAndReset(Stmt.Put, bindCode)
    of WriteOpKind.Del:
      ?db.stepAndReset(Stmt.Del, db.stmts[Stmt.Del].bindBlob(1, op.key))
  db.stepAndReset(Stmt.Commit)

proc sqliteWrite(db: RootRef, batch: WriteBatch): KvResult[void] =
  let sdb = SqliteKvStore(db)
  ?sdb.stepAndReset(Stmt.Begin)
  let res = sdb.applyAndCommit(batch)
  if res.isErr:
    # After a full disk or an I/O error SQLite can end the transaction itself.
    # The rollback then gives an error, which has no use.
    discard sdb.stepAndReset(Stmt.Rollback)
  res

proc sqliteClose(db: RootRef): KvResult[void] =
  SqliteKvStore(db).release()

proc sqliteKvStore*(path: string): KvResult[KvStore] =
  ## Opens the database file at `path`. Makes the file when it is absent.
  let
    db = SqliteKvStore()
    # `sqlite3_open_v2` can give a handle together with an error. Thus each
    # error path releases the handle.
    res =
      if sqlite3_open_v2(
          cstring(path), addr db.conn,
          cint(SQLITE_OPEN_READWRITE or SQLITE_OPEN_CREATE), nil) != SQLITE_OK:
        KvResult[void].err(db.conn.errorText("open"))
      else:
        db.setup()
  res.isOkOr:
    discard db.release()
    return err(error)
  ok(KvStore.init(db, sqliteGet, sqliteWrite, sqliteClose))

{.pop.}
