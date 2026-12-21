# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Key-value store backend in memory, for tests.

{.push raises: [], gcsafe.}

import
  std/tables,
  results,
  ../../logos_chain/db/kvstore

type MemKvStore = ref object of RootObj
  records: Table[seq[byte], seq[byte]]

proc memGet(
    db: RootRef, key: openArray[byte]): KvResult[Opt[seq[byte]]] =
  MemKvStore(db).records.withValue(@key, value):
    return ok(Opt.some(value[]))
  ok(Opt.none(seq[byte]))

proc memWrite(db: RootRef, batch: WriteBatch): KvResult[void] =
  let mem = MemKvStore(db)
  for op in batch.ops:
    case op.kind
    of WriteOpKind.Put:
      mem.records[op.key] = op.value
    of WriteOpKind.Del:
      mem.records.del(op.key)
  ok()

proc memClose(db: RootRef): KvResult[void] =
  ok()

func memKvStore*(): KvStore =
  ## A store in memory. Its operations cannot fail.
  KvStore.init(MemKvStore(), memGet, memWrite, memClose)

{.pop.}
