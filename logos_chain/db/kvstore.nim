# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Byte-level key-value store with atomic write batches.
## A key has one byte or more. A store is used from one thread.

{.push raises: [], gcsafe.}

import
  std/tables,
  results

type
  KvResult*[T] = Result[T, string]

  WriteOpKind {.pure.} = enum
    Put
    Del

  WriteOp = object
    kind: WriteOpKind
    key, value: seq[byte]

  WriteBatch* = object
    ops: seq[WriteOp]

  GetProc = proc(
    db: RootRef, key: openArray[byte]): KvResult[Opt[seq[byte]]] {.
    nimcall, gcsafe, raises: [].}
  WriteProc = proc(db: RootRef, batch: WriteBatch): KvResult[void] {.
    nimcall, gcsafe, raises: [].}

  # A table of proc pointers. A new backend changes no caller.
  KvStore* = ref object
    ## A key-value store with atomic write batches.
    obj: RootRef
    getProc: GetProc
    writeProc: WriteProc

  MemKvStore* = ref object of RootObj
    ## A store in memory. Its operations cannot fail.
    records: Table[seq[byte], seq[byte]]

func put*(batch: var WriteBatch, key: openArray[byte], value: sink seq[byte]) =
  ## Adds a write of `value` at `key`. The write replaces a present value.
  batch.ops.add WriteOp(kind: WriteOpKind.Put, key: @key, value: value)

func del*(batch: var WriteBatch, key: openArray[byte]) =
  ## Adds a delete of `key`. The delete of an absent key is not an error.
  batch.ops.add WriteOp(kind: WriteOpKind.Del, key: @key)

proc get*(db: KvStore, key: openArray[byte]): KvResult[Opt[seq[byte]]] =
  ## Value at `key`, or `none` when the key is absent.
  db.getProc(db.obj, key)

proc write*(db: KvStore, batch: WriteBatch): KvResult[void] =
  ## Applies all operations in order, or none. A later `get` sees the batch.
  db.writeProc(db.obj, batch)

proc memGet(
    db: RootRef, key: openArray[byte]): KvResult[Opt[seq[byte]]] {.nimcall.} =
  MemKvStore(db).records.withValue(@key, value):
    return ok(Opt.some(value[]))
  ok(Opt.none(seq[byte]))

proc memWrite(db: RootRef, batch: WriteBatch): KvResult[void] {.nimcall.} =
  let mem = MemKvStore(db)
  for op in batch.ops:
    case op.kind
    of WriteOpKind.Put:
      mem.records[op.key] = op.value
    of WriteOpKind.Del:
      mem.records.del(op.key)
  ok()

func init*(T: type MemKvStore): T =
  T()

func kvStore*(db: MemKvStore): KvStore =
  ## `KvStore` interface of `db`.
  KvStore(obj: db, getProc: memGet, writeProc: memWrite)

{.pop.}
