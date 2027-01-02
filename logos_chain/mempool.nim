# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## In-memory transaction pool for Mantle transactions.
## Transactions are stored in insertion order and dynamically evaluated against
## active LedgerState base fee rates during block proposal construction.
## Spec: [Execution Market — Block Construction](https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/execution-market.md#block-builder-mechanism-block-construction)
## Spec: [Mempool 1.3.0](https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/mempool.md#retirement)

{.push raises: [], gcsafe.}

import
  std/[deques, tables],
  minilru,
  results,
  ./core/era/schedule,
  ./core/mantle/[gas, proofs, tx_hashing, tx_types, tx_validation]

export results

from ./consensus/clock import WallclockSeconds
from ./core/mantle/primitives import SlotNumber

const DefaultMempoolCapacity = 10_240

func maxMempoolCapacity*(
    securityParam: uint64, maxTransactions: uint16): uint64 =
  ## Returns mempool capacity as 10x the maximum unfinalized branch transactions.
  10 * max(securityParam, 1'u64) * uint64(maxTransactions)

type
  MempoolError* {.pure.} = enum
    TxNotFound

  MempoolItem = ref object
    tx*: ValidSignedMantleTx
    addedAtSlot*: SlotNumber
    admittedAt*: WallclockSeconds
    retiredAt: WallclockSeconds
    byteSize*: Opt[int] ## Lazily computed serialized byte length; cached on first proposal evaluation to avoid re-encoding
    execGas*: Opt[Gas]  ## Lazily computed execution gas; cached on first proposal evaluation to avoid repeated gas checks

  TimedHash = tuple[hash: Hash32, time: WallclockSeconds]

  Mempool* = ref object
    eras: EraSchedule
      # Mempool, Parameters: "`TRANSACTION_TTL` and `RETIREMENT_GRACE` are
      # era parameters ... Those in force are those of the era in force."
    txs*: Table[Hash32, MempoolItem]
    byPrefix: Table[TxReference, MempoolItem]
      # One transaction for each prefix, over `txs` and `graceCache`
      # together.
    queue: Deque[MempoolItem]
      # Pending items in admission order. Each admission makes a new item.
      # An entry that is not the item that `txs` holds for its hash is out
      # of date: the transaction left the pending set, or it became pending
      # again.
    graceCache*: LruCache[Hash32, MempoolItem]
      # The retired transactions. The bound is a local memory limit and not
      # a spec rule. `prune` discards an entry after the grace time.
    retiredQueue: Deque[TimedHash]
      # Retired hashes in retirement order, each with its `retiredAt`. It has
      # no bound of its own: it holds at most the retirements of one grace
      # time, and the entries that are out of date.
    capacity*: uint64
    lastAddedSlot*: SlotNumber
    lastAdmittedAt: WallclockSeconds
    lastRetiredAt: WallclockSeconds

func len*(m: Mempool): int =
  m.txs.len

func init*(_: typedesc[Mempool], eras: EraSchedule,
    capacity = uint64(DefaultMempoolCapacity)): Mempool =
  ## A pool that reads its TTL and its grace time from `eras`.
  let cap = max(capacity, 1'u64)
  Mempool(
    eras: eras,
    graceCache: LruCache[Hash32, MempoolItem].init(int(cap)),
    capacity: cap
  )

func age(now, since: WallclockSeconds): uint64 =
  # The spec subtracts unbounded integers, where a negative age is not yet
  # due. The times here are `uint64`, and the clamp in `add` and in `retire`
  # can put `since` above `now` when the clock moves backward. Thus, the age
  # saturates at 0.
  if now > since: now - since else: 0

func isPending(m: Mempool, entry: MempoolItem): bool =
  # False for an entry of `queue` that is out of date.
  m.txs.withValue(entry.tx.hash, held):
    return held[] == entry
  false

iterator pendingItems*(m: Mempool): MempoolItem =
  ## The pending transactions in admission order.
  for entry in m.queue:
    if m.isPending(entry):
      yield entry

func isRetired(m: Mempool, entry: TimedHash): bool =
  # False for an entry of `retiredQueue` that is out of date: the
  # transaction became pending again, the cache evicted it, or it
  # was retired again at a later time. Only the grace cache is read.
  let item = m.graceCache.peek(entry.hash).valueOr:
    return false
  item.retiredAt == entry.time

proc unindexPrefix(m: Mempool, hash: Hash32) =
  # Each prefix has one transaction. Thus, the entry of this prefix is `hash`.
  m.byPrefix.del(txReference(hash))

proc remove*(m: Mempool, hash: Hash32) =
  ## Discards a pending transaction. It does not stay resolvable.
  var item: MempoolItem
  if m.txs.pop(hash, item):
    m.unindexPrefix(hash)

proc retire(m: Mempool, hash: Hash32, now: WallclockSeconds) =
  # Mempool, Effects of Retirement: `retire`. The caller runs `prune` first.
  var item: MempoolItem
  if not m.txs.pop(hash, item):
    return
  # The clamp keeps `retiredQueue` in time order when the clock moves backward.
  let retiredAt = max(now, m.lastRetiredAt)
  item.retiredAt = retiredAt
  # The hash stays in the index. An entry that the cache evicts leaves it.
  for entry in m.graceCache.putWithEvicted(hash, item):
    if entry.evicted:
      m.unindexPrefix(entry.key)
  m.retiredQueue.addLast((hash, retiredAt))
  m.lastRetiredAt = retiredAt

proc prune*(m: Mempool, now: WallclockSeconds) =
  ## Discards each retired transaction whose retirement is as old as the
  ## grace time of the era in force at `now`, or older.
  # Mempool, Effects of Retirement: `prune`.
  let grace = m.eras.parametersInForce(now).mempool.retirementGraceInSeconds
  while m.retiredQueue.len > 0:
    let entry = m.retiredQueue.peekFirst()
    if not m.isRetired(entry):
      discard m.retiredQueue.popFirst()
    elif age(now, entry.time) >= grace:
      discard m.retiredQueue.popFirst()
      m.graceCache.del(entry.hash)
      m.unindexPrefix(entry.hash)
    else:
      break

proc compactQueue(m: Mempool) =
  var newQueue = initDeque[MempoolItem](m.txs.len)
  for entry in m.pendingItems:
    newQueue.addLast(entry)
  m.queue = newQueue

proc add*(
    m: Mempool,
    tx: sink ValidSignedMantleTx,
    currentSlot: SlotNumber,
    now: WallclockSeconds,
): bool =
  ## Admits `tx` at slot `currentSlot` and time `now`. False when the pool
  ## holds the transaction, or another one with the same prefix.
  # Mempool, Effects of Retirement: the node "runs `prune` before it admits
  # a transaction".
  m.prune(now)
  # Clamp to the last slot and time, to keep the queue in admission order
  # against minor clock skew and NTP slewing.
  let
    effectiveSlot = max(currentSlot, m.lastAddedSlot)
    admittedAt = max(now, m.lastAdmittedAt)
    hash = tx.hash
    prefix = txReference(hash)
  if hash in m.txs:
    return false

  # One transaction for each prefix; the first one stays. The spec calls a
  # prefix collision infeasible, and the body root check catches a wrong
  # resolution.
  m.byPrefix.withValue(prefix, held):
    if held[].tx.hash != hash:
      return false

  # A hash in the grace cache moves back to the active set.
  discard m.graceCache.pop(hash)

  while uint64(m.txs.len) >= m.capacity and m.queue.len > 0:
    # Evict oldest transaction to grace cache when capacity is reached
    let oldest = m.queue.popFirst()
    if m.isPending(oldest):
      m.retire(oldest.tx.hash, now)
      break

  if m.queue.len > int(m.capacity * 2) and m.txs.len < m.queue.len div 2:
    m.compactQueue()

  let item = MempoolItem(
    tx: tx,
    addedAtSlot: effectiveSlot,
    admittedAt: admittedAt,
    byteSize: Opt.none(int),
    execGas: Opt.none(Gas),
  )
  m.txs[hash] = item
  m.byPrefix[prefix] = item
  m.queue.addLast(item)
  m.lastAddedSlot = effectiveSlot
  m.lastAdmittedAt = admittedAt
  true

func contains*(m: Mempool, hash: Hash32): bool =
  ## Returns true if the transaction is in the active mempool or grace cache.
  ## Any transaction present here has already passed stateless validation.
  hash in m.txs or m.graceCache.peek(hash).isSome

func get*(m: Mempool, hash: Hash32): Result[ValidSignedMantleTx, MempoolError] =
  m.txs.withValue(hash, item):
    return ok(item[].tx)
  let item = m.graceCache.peek(hash).valueOr:
    return err(MempoolError.TxNotFound)
  ok(item.tx)

func resolve*(m: Mempool, reference: TxReference): Opt[ValidSignedMantleTx] =
  ## The local transaction whose hash starts with `reference`, if one exists.
  # The index covers the active set and the grace cache.
  m.byPrefix.withValue(reference, item):
    return Opt.some(item[].tx)
  Opt.none(ValidSignedMantleTx)

proc retireExpired*(m: Mempool, now: WallclockSeconds) =
  ## Retires each pending transaction whose age reaches the TTL of the era
  ## in force at `now`.
  # Mempool, Expiry: "A pending transaction whose age reaches
  # `TRANSACTION_TTL` is retired."
  m.prune(now)
  let ttl = m.eras.parametersInForce(now).mempool.transactionTtlInSeconds
  while m.queue.len > 0:
    let entry = m.queue.peekFirst()
    if not m.isPending(entry):
      # An entry that is out of date does not stop the loop. If it did, each
      # transaction behind it would expire late.
      discard m.queue.popFirst()
    elif age(now, entry.admittedAt) >= ttl:
      discard m.queue.popFirst()
      m.retire(entry.tx.hash, now)
    else:
      break

proc pruneTxs*(
    m: Mempool,
    txs: openArray[ValidSignedMantleTx],
    now: WallclockSeconds,
) =
  ## Retires the transactions of a block that entered the canonical chain.
  # TODO(mempool): Retain mined transactions in graceCache so concurrent or competing
  # fork proposals can resolve shared references during block reconstruction.
  # In a follow-up PR, replace this with an unfinalized canonical transaction index
  # (tip to LIB) to eliminate reliance on bounded LRU grace eviction under high mempool churn.
  m.prune(now)
  for vtx in txs:
    m.retire(vtx.hash, now)

func getKnownValid*(m: Mempool, htx: HashedSignedMantleTx): Opt[ValidSignedMantleTx] =
  ## Fast-path validation check: retrieves an already-validated transaction from the active mempool
  ## or grace cache with identical cryptographic proofs using precomputed `htx.hash`.
  ## Pre-checks:
  ## 1. Mempool existence & non-emptiness guard (< 1 ns)
  ## Lookup & verification:
  ## 2. Active mempool / grace cache lookup via `m.get` (~10 ns)
  ## 3. Fast path: Pointer identity comparison `vtx.hashed == htx` (< 1 ns)
  ## 4. Fallback: Proof equivalence memory comparison via `sameOpProofs` (~10-20 ns)
  if m == nil or (m.len == 0 and m.graceCache.len == 0):
    return Opt.none(ValidSignedMantleTx)

  let vtx = m.get(htx.hash).valueOr:
    return Opt.none(ValidSignedMantleTx)

  if vtx.hashed == htx or sameOpProofs(vtx.opProofs, htx.opProofs):
    return Opt.some(vtx)

  Opt.none(ValidSignedMantleTx)

{.pop.}
