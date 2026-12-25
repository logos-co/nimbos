# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  results,
  ../testutil,
  ../db/mem_kvstore,
  ../logos_chain/sync/helpers,
  ../../logos_chain/chain/[chain, recovery],
  ../../logos_chain/core/types
from ../../logos_chain/core/mantle/primitives import SlotNumber

type Restart = object
  # A chain with the Online rule and `securityParam = 1`, and a second chain
  # that did the restore from the same store.
  original, restarted: Chain
  b1, b2, carrier: Block

func alwaysStop(): bool = true

proc child(
    parent: Block | ValidBlock, slot: SlotNumber,
    uncles: openArray[SignedHeader] = [], tag: byte = 0,
    txs: openArray[HashedSignedMantleTx] = [],
): Block =
  childBlock(parent.header, blockId(parent.header), slot, txs, uncles, tag = tag)

proc restartWithUncle(): Restart =
  # Slot 100 starts the second epoch, so `b1` makes an epoch change. The
  # uncle is a fork block over `b1` that is not applied. `b2` carries one
  # transaction, so the two chains charge no fees.
  let
    genesis = testGenesisBlock()
    kv = memKvStore()
    b1 = child(genesis, 100)
    b2 = child(b1, 101, txs = [hashedSignedTxWithOps(1, 1)])
    uncle = child(b1, 102, tag = 1)
    carrier = child(b2, 103, [SignedHeader(header: uncle.header, signature: uncle.signature)])
  var
    original = initTestChain(genesis, securityParam = 1, kv = kv)
    restarted = initTestChain(genesis, securityParam = 1, kv = kv)
  original.chargeNoFees()
  restarted.chargeNoFees()
  original.switchToOnline()
  check:
    original.tryApplyBlock(b1).isOk
    original.tryApplyBlock(b2).isOk
    original.tryApplyBlock(carrier).isOk
    restarted.restore(neverStop).isOk
  Restart(
    original: original, restarted: restarted, b1: b1, b2: b2, carrier: carrier)

suite "chain/recovery":
  test "a restart gives the same tip, LIB and tip state, and the next block applies":
    # Fails if the replay gives no uncle slots to the ledger, if it drops the
    # transactions of a stored block, if the head is not stored, or if the
    # replay order is wrong.
    var
      r = restartWithUncle()
      # The channel of the one inscription of `hashedSignedTxWithOps(1, 1)`.
      channelId: ChannelId
    channelId[0] = 1
    let
      tipId = blockId(r.carrier.header)
      restored = r.restarted.ledger.state(tipId).expect("state of the restored tip")
      original = r.original.ledger.state(tipId).expect("state of the tip")
    check:
      r.restarted.consensus.canonicalTip.id == tipId
      r.restarted.consensus.latestImmutable.id == blockId(r.b2.header)
      # The slots 100, 101 and 103 of the blocks, and the slot 102 of the uncle.
      restored.epochs.blockDensity.density == 4
      restored.epochs.lastAppliedSlot == 103
      channelId in restored.mantleLedger.channels
    # Each line compares values of one type. An `==` on the whole state does
    # not find the `==` of the trie maps in the nested objects, and then
    # compares their nodes by reference.
    check:
      restored.blockNumber == original.blockNumber
      restored.cryptarchiaLedger == original.cryptarchiaLedger
      restored.mantleLedger.channels == original.mantleLedger.channels
      restored.mantleLedger.channelNotes == original.mantleLedger.channelNotes
      restored.sdp.state == original.sdp.state
      restored.sdp.lastEpochStarted == original.sdp.lastEpochStarted
      restored.epochs.nonce == original.epochs.nonce
      restored.epochs.previousNonce == original.epochs.previousNonce
      restored.epochs.activeEpoch == original.epochs.activeEpoch
      restored.epochs.nextEpoch == original.epochs.nextEpoch
      restored.epochs.txDensity == original.epochs.txDensity
      restored.feeMarket == original.feeMarket
      restored.feeWindow == original.feeWindow
      restored.pow.rewardPool == original.pow.rewardPool
      restored.pow.epochReward == original.pow.epochReward
      restored.pow.pendingRefill == original.pow.pendingRefill
      restored.pow.difficultyReward == original.pow.difficultyReward
      restored.pow.nullifiers == original.pow.nullifiers
      restored.pow.blockSlots == original.pow.blockSlots

    # The restore leaves the Bootstrap rule. With the Online rule, the next
    # block moves the restored LIB by one block.
    r.restarted.switchToOnline()
    check:
      r.restarted.tryApplyBlock(child(r.carrier, 104)).isOk
      r.restarted.consensus.latestImmutable.id == tipId

  test "a restart keeps the state of the LIB and no state below it":
    # Fails if the replay keeps all states, or prunes the state of the LIB.
    let r = restartWithUncle()
    check:
      not r.restarted.ledger.hasState(blockId(r.original.genesisBlock.header))
      not r.restarted.ledger.hasState(blockId(r.b1.header))
      r.restarted.ledger.hasState(blockId(r.b2.header))
      r.restarted.ledger.hasState(blockId(r.carrier.header))

  test "a restart gives the LIB that switchToOnline moved":
    # Fails if `switchToOnline` does not store the head.
    let
      genesis = testGenesisBlock()
      kv = memKvStore()
      b1 = child(genesis, 1)
      b2 = child(b1, 2)
      b3 = child(b2, 3)
    var original = initTestChain(genesis, securityParam = 1, kv = kv)
    check:
      original.tryApplyBlock(b1).isOk
      original.tryApplyBlock(b2).isOk
      original.tryApplyBlock(b3).isOk
    original.switchToOnline()
    check restoredChain(genesis, kv, securityParam = 1).consensus.latestImmutable.id ==
      blockId(b2.header)

  test "a restart with the Bootstrap rule refuses a fork below the stored LIB":
    # Fails if `restore` does not set the stored LIB in the block tree.
    var r = restartWithUncle()
    check:
      r.restarted.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap
      # `b1` is below the stored LIB `b2`.
      r.restarted.tryApplyBlock(child(r.b1, 104, tag = 2)).error.kind ==
        BlockApplyErrorKind.UnviableFork

  test "a restart after a reorg gives the tip of the winning branch":
    # Fails if the replay reads the block of the losing branch, which is
    # still in the store.
    let
      genesis = testGenesisBlock()
      kv = memKvStore()
      b1 = child(genesis, 1)
      loser = child(b1, 2)
      winner2 = child(b1, 3, tag = 1)
      winner3 = child(winner2, 4)
    var original = initTestChain(genesis, securityParam = 10, kv = kv)
    check:
      original.tryApplyBlock(b1).isOk
      original.tryApplyBlock(loser).isOk
      original.tryApplyBlock(winner2).isOk
      original.tryApplyBlock(winner3).isOk
    check restoredChain(genesis, kv, securityParam = 10).consensus.canonicalTip.id ==
      blockId(winner3.header)

  test "a stop request ends the restore and does not change the store":
    # Fails if the operator cannot stop the replay, or if a stopped replay
    # changes the store.
    let
      genesis = testGenesisBlock()
      kv = memKvStore()
      b1 = child(genesis, 1)
      b2 = child(b1, 2)
    var
      original = initTestChain(genesis, kv = kv)
      stopped = initTestChain(genesis, kv = kv)
    check:
      original.tryApplyBlock(b1).isOk
      original.tryApplyBlock(b2).isOk
      stopped.restore(alwaysStop).isErr
      restoredChain(genesis, kv).consensus.canonicalTip.id ==
        blockId(b2.header)

{.pop.}
