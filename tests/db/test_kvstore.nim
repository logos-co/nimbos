# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/os,
  results,
  ../../logos_chain/db/[kvstore, kvstore_sqlite],
  ../testutil

const
  KeyA = [1'u8]
  KeyB = [2'u8]
  KeyC = [3'u8]
  AbsentKey = [4'u8]

suite "db/kvstore":
  test "a batch writes a key, replaces a value and deletes a key":
    withTempDir(dir, "test_kvstore_batch"):
      let kv = sqliteKvStore(dir / "kv.sqlite3").expect("the store opens")
      var first: WriteBatch
      first.put(KeyA, @[10'u8])
      first.put(KeyB, @[20'u8])
      check kv.write(first).isOk

      var second: WriteBatch
      second.put(KeyA, @[11'u8, 12])
      second.del(KeyB)
      second.put(KeyC, @[30'u8])
      check:
        kv.write(second).isOk
        kv.get(KeyA).get == Opt.some(@[11'u8, 12])
        kv.get(KeyB).get.isNone
        kv.get(KeyC).get == Opt.some(@[30'u8])
        kv.get(AbsentKey).get.isNone
        kv.close().isOk

  test "the data is present after a close and a second open":
    withTempDir(dir, "test_kvstore_reopen"):
      let
        path = dir / "kv.sqlite3"
        first = sqliteKvStore(path).expect("the store opens")
      var batch: WriteBatch
      batch.put(KeyA, @[10'u8])
      check:
        first.write(batch).isOk
        first.close().isOk

      let second = sqliteKvStore(path).expect("the store opens again")
      check:
        second.get(KeyA).get == Opt.some(@[10'u8])
        second.close().isOk

  test "a second open of a file that is in use returns an error":
    withTempDir(dir, "test_kvstore_lock"):
      let
        path = dir / "kv.sqlite3"
        first = sqliteKvStore(path).expect("the store opens")
      check:
        sqliteKvStore(path).isErr
        first.close().isOk

{.pop.}
