# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/tables,
  unittest2,
  minilru,
  ../../logos_chain/core/crypto/types,
  ../../logos_chain/core/mantle/primitives,
  ../../logos_chain/core/types,
  ../../logos_chain/mempool,
  ./mantle/test_helpers,
  ../testutil

from ../ledger/test_helpers import testEraRecord, testEras

const
  # The mempool times of the test era record, in seconds.
  Ttl = testEraRecord().mempool.transactionTtlInSeconds
  Grace = testEraRecord().mempool.retirementGraceInSeconds

suite "mempool":
  test "mempool lifecycle (add, contains, get, len)":
    var m = Mempool.init(testEras())
    check m.len == 0

    let
      tx1 = minimalValidSignedTx()
      hash1 = tx1.hash

    # Add transaction
    check m.addAt(tx1, SlotNumber(0)) == true
    check m.len == 1
    check hash1 in m

    let got1 = m.get(hash1).get()
    check got1.tx.ops.len == tx1.tx.ops.len

    # Duplicate add
    check m.addAt(tx1, SlotNumber(0)) == false
    check m.len == 1

    # Fetch missing transaction
    var missingHash: Hash32
    missingHash[0] = 99'u8
    check m.get(missingHash).error == MempoolError.TxNotFound

  test "mempool gracefully handles backward slot clock skew":
    var m = Mempool.init(testEras())
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)

    # Add first tx at slot 5 and time 5
    check m.addAt(tx1, SlotNumber(5)) == true

    # Add second tx at slot 4 and time 4 (simulating backward NTP slew) - should clamp without asserting
    check m.addAt(tx2, SlotNumber(4)) == true
    check m.len == 2

  test "pruneTxs removes committed transactions":
    var m = Mempool.init(testEras())
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)

    check m.addAt(tx1, SlotNumber(0)) == true
    check m.addAt(tx2, SlotNumber(0)) == true

    m.pruneTxs([tx1], 0)

    check tx1.hash notin m.txs
    check tx1.hash in m
    check m.get(tx1.hash).isOk
    check tx2.hash in m
    check m.len == 1

  test "retireExpired keeps a transaction at age TTL - 1 and retires it at age TTL":
    # Guard: an expiry that counts slots, or that needs an age above the TTL.
    var m = Mempool.init(testEras())
    let tx = mkValidTxWithOps(1, 1)
    check m.add(tx, SlotNumber(0), 100)

    m.retireExpired(100 + Ttl - 1)
    check tx.hash in m.txs

    m.retireExpired(100 + Ttl)
    check:
      tx.hash notin m.txs
      # A retired transaction stays resolvable for the grace time.
      m.resolve(txReference(tx.hash)).isSome

  test "prune keeps a retired transaction resolvable at grace - 1 and discards it at grace":
    # Guard: a retired transaction that stays until the cache evicts it.
    var m = Mempool.init(testEras())
    let tx = mkValidTxWithOps(1, 1)
    check m.add(tx, SlotNumber(0), 100)
    m.pruneTxs([tx], 200)

    m.prune(200 + Grace - 1)
    check m.resolve(txReference(tx.hash)).isSome

    m.prune(200 + Grace)
    check:
      m.resolve(txReference(tx.hash)).isNone
      tx.hash notin m

  test "add discards a retired transaction whose grace time is over":
    # Guard: an admission that does not run `prune` first.
    var m = Mempool.init(testEras())
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)
    check m.add(tx1, SlotNumber(0), 100)
    m.pruneTxs([tx1], 200)

    check:
      m.add(tx2, SlotNumber(0), 200 + Grace)
      m.resolve(txReference(tx1.hash)).isNone

  test "retireExpired and prune keep a transaction when the clock moves backward below its stored time":
    # Guard: an age from a subtraction that wraps. It is near 2^64 here.
    var m = Mempool.init(testEras())
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)
    check:
      m.add(tx1, SlotNumber(0), 1000)
      m.add(tx2, SlotNumber(0), 1000)
    m.pruneTxs([tx2], 1000)

    m.retireExpired(10)
    m.prune(10)
    check:
      tx1.hash in m.txs
      m.resolve(txReference(tx2.hash)).isSome

  test "retireExpired retires a transaction that is behind an entry that was retired and admitted again":
    # Guard: a loop that stops at the old queue entry of `tx1`. That entry
    # then points to the new admission of `tx1`, which is not due.
    var m = Mempool.init(testEras())
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)
    check:
      m.add(tx1, SlotNumber(0), 100)
      m.add(tx2, SlotNumber(0), 200)
    # A block includes `tx1`, then a reorganisation admits it again.
    m.pruneTxs([tx1], 300)
    check m.add(tx1, SlotNumber(0), 400)

    m.retireExpired(200 + Ttl)
    check:
      tx2.hash notin m.txs
      tx1.hash in m.txs

  test "capacity limit evicts oldest tx to graceCache":
    var m = Mempool.init(testEras(), capacity = 2)
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)
      tx3 = mkValidTxWithOps(1, 3)

    check m.addAt(tx1, SlotNumber(1)) == true
    check m.addAt(tx2, SlotNumber(2)) == true
    check m.len == 2

    # Adding 3rd transaction evicts tx1 (oldest) to graceCache
    check m.addAt(tx3, SlotNumber(3)) == true
    check m.len == 2
    check tx1.hash notin m.txs
    check tx1.hash in m
    check tx2.hash in m
    check tx3.hash in m
    check m.get(tx1.hash).isOk

    # Re-adding tx1 (currently in graceCache) removes it from grace and promotes back to active txs
    check m.addAt(tx1, SlotNumber(4)) == true
    check tx1.hash in m.txs

  test "add clamps a slot and a time that move backward to those of the last admission":
    var m = Mempool.init(testEras())
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)

    check m.addAt(tx1, SlotNumber(10)) == true
    check m.lastAddedSlot == SlotNumber(10)

    # Adding with a backwards slot and time (e.g. NTP slew) clamps to the
    # slot and the time of the last admission (10)
    check m.addAt(tx2, SlotNumber(5)) == true
    check m.lastAddedSlot == SlotNumber(10)
    check m.txs[tx2.hash].admittedAt == 10

  test "getKnownValid matrix (D2)":
    var m = Mempool.init(testEras(), capacity = 2)
    let
      vtx1 = mkValidTxWithOps(1, 1)
      vtx2 = mkValidTxWithOps(1, 2)
      vtx3 = mkValidTxWithOps(1, 3)
      nilM: Mempool = nil

    # 1. Empty or nil mempool returns none
    check m.getKnownValid(vtx1.hashed).isNone
    check nilM.getKnownValid(vtx1.hashed).isNone

    # Add vtx1 to mempool
    check m.addAt(vtx1, SlotNumber(1)) == true

    # 2. Same ref hits
    check m.getKnownValid(vtx1.hashed).isSome

    # 3. Equal but distinct ref hits
    let vtx1Clone = mkHashedSignedTx(vtx1.hashed.signedTx, vtx1.hash)
    check m.getKnownValid(vtx1Clone).isSome

    # 4. Same hash with different proofs misses (consensus critical!)
    var badProofStx = vtx1.hashed.signedTx
    badProofStx.opProofs = @[OpProof(kind: opfChannelInscribe, ed25519SigProof: Ed25519Signature(data: [0xFF'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))]
    let badProofHtx = mkHashedSignedTx(badProofStx, vtx1.hash)
    check m.getKnownValid(badProofHtx).isNone

    # 5. Grace cache hit works: add vtx2 and vtx3 to evict vtx1 into grace cache
    check m.addAt(vtx2, SlotNumber(2)) == true
    check m.addAt(vtx3, SlotNumber(3)) == true
    # Capacity is 2, so vtx1 was evicted into graceCache
    check vtx1.hash notin m.txs
    check m.graceCache.peek(vtx1.hash).isSome
    check m.getKnownValid(vtx1.hashed).isSome

  test "resolve follows a transaction through the grace cache and eviction":
    # Guard: every prefix index update in `add` and `remove`.
    var m = Mempool.init(testEras(), capacity = 1)
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)
      tx3 = mkValidTxWithOps(1, 3)

    check m.addAt(tx1, SlotNumber(1))
    check m.addAt(tx2, SlotNumber(1)) # tx1 moves to the grace cache
    check m.resolve(txReference(tx1.hash)).get().hash == tx1.hash

    # A promotion keeps the prefix resolvable.
    check m.addAt(tx1, SlotNumber(1))
    check m.resolve(txReference(tx1.hash)).get().hash == tx1.hash

    # tx1 moves to the grace cache again, and the cache evicts tx2.
    check m.addAt(tx3, SlotNumber(1))
    check m.resolve(txReference(tx2.hash)).isNone

    m.remove(tx3.hash)
    check m.resolve(txReference(tx3.hash)).isNone

  test "add keeps the first of two transactions with the same prefix":
    var
      m = Mempool.init(testEras())
      hash1 = Hash32.default
      hash2 = Hash32.default
    hash1[^1] = 1
    hash2[^1] = 2
    let
      first = mkValidTx(mkHashedSignedTx(mkValidTxWithOps(1, 1).hashed.signedTx, hash1))
      second = mkValidTx(mkHashedSignedTx(mkValidTxWithOps(1, 2).hashed.signedTx, hash2))
      reference = txReference(hash1)
    check:
      reference == txReference(hash2)
      m.addAt(first, SlotNumber(1))
      not m.addAt(second, SlotNumber(1))
      hash2 notin m
      m.resolve(reference).get().hash == hash1

    # The prefix becomes free when the first transaction leaves.
    m.remove(hash1)
    check:
      m.addAt(second, SlotNumber(1))
      m.resolve(reference).get().hash == hash2

{.pop.}
