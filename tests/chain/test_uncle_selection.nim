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
  unittest2,
  ../../logos_chain/chain/[chain, uncle_selection],
  ../../logos_chain/core/types,
  ../logos_chain/sync/helpers,
  ../testutil

from ../ledger/test_helpers import testErasWith, twoErasWith

suite "chain/uncle_selection":
  test "selectUncles orders by (parentSlot, uncleSlot, blockId), deduplicates slots, and caps at max_uncles":
    let
      validGenesisTx = testValidGenesisTx()
      genesis = createGenesisBlock(validGenesisTx)
      gBlock = initGenesisBlock(validGenesisTx)
    var chain = initTestChain(genesis, securityParam = 10, uncleWindowSlots = 20)
    chain.switchToOnline()

    # Canonical chain: genesis(0) -> b1(1) -> b2(4) -> b3(7)
    let
      b1 = childBlock(gBlock.header, blockId(gBlock.header), 1, [])
      b2 = childBlock(b1.header, blockId(b1.header), 4, [])
      b3 = childBlock(b2.header, blockId(b2.header), 7, [])
    check:
      chain.tryApplyBlock(b1).isOk
      chain.tryApplyBlock(b2).isOk
      chain.tryApplyBlock(b3).isOk

    # Forks off b1 (parentSlot = 1):
    # - uSlot2a & uSlot2b share slot 2 (only smaller BlockId should win)
    # - uGrandchild extends uSlot2a (depth > 1 off canonical chain -> excluded)
    # - uSlot3 at slot 3
    let
      uSlot2a = childBlock(b1.header, blockId(b1.header), 2, [], tag = 1)
      uSlot2b = childBlock(b1.header, blockId(b1.header), 2, [], tag = 2)
      uGrandchild = childBlock(uSlot2a.header, blockId(uSlot2a.header), 5, [], tag = 3)
      uSlot3 = childBlock(b1.header, blockId(b1.header), 3, [], tag = 4)
      # Forks off b2 (parentSlot = 4): slots 5, 6, 8 (3 candidates -> 5th overall hits the max_uncles = 4 cap)
      uSlot5 = childBlock(b2.header, blockId(b2.header), 5, [], tag = 5)
      uSlot6 = childBlock(b2.header, blockId(b2.header), 6, [], tag = 6)
      uSlot8 = childBlock(b2.header, blockId(b2.header), 8, [], tag = 7)
    for f in [uSlot2a, uSlot2b, uGrandchild, uSlot3, uSlot5, uSlot6, uSlot8]:
      check chain.tryApplyBlock(f).isOk

    let
      id2a = blockId(uSlot2a.header)
      id2b = blockId(uSlot2b.header)
      smallerSlot2 =
        if cmpMem(unsafeAddr id2a[0], unsafeAddr id2b[0], sizeof(BlockId)) < 0: uSlot2a.header
        else: uSlot2b.header
      uncles = selectUncles(
        chain.consensus, chain.blockStore, chain.ledger,
        blockId(b3.header), SlotNumber(10))

    check:
      uncles.len == 4
      uncles[0].header == smallerSlot2
      uncles[1].header == uSlot3.header
      uncles[2].header == uSlot5.header
      uncles[3].header == uSlot6.header

  test "selectUncles returns 2 uncles when max_uncles is 2 and 3 are valid":
    # Fails on a fixed limit of 4 uncles.
    let
      eras = testErasWith:
        record.cryptarchia.maxUncles = 2
      validGenesisTx = testValidGenesisTx()
      genesis = createGenesisBlock(validGenesisTx)
      gBlock = initGenesisBlock(validGenesisTx)
    var chain = initTestChain(
      genesis, securityParam = 10, uncleWindowSlots = 20,
      eras = eras)
    chain.switchToOnline()

    # Chain: genesis(0) -> b1(1) -> b2(5). Three forks off b1, at slots 2, 3
    # and 4.
    let
      b1 = childBlock(gBlock.header, blockId(gBlock.header), 1, [])
      b2 = childBlock(b1.header, blockId(b1.header), 5, [])
      forks = [
        childBlock(b1.header, blockId(b1.header), 2, [], tag = 1),
        childBlock(b1.header, blockId(b1.header), 3, [], tag = 2),
        childBlock(b1.header, blockId(b1.header), 4, [], tag = 3)]
    for blk in [b1, b2, forks[0], forks[1], forks[2]]:
      check chain.tryApplyBlock(blk).isOk

    let uncles = selectUncles(
      chain.consensus, chain.blockStore, chain.ledger,
      blockId(b2.header), SlotNumber(10))
    check:
      uncles.len == 2
      uncles[0].header == forks[0].header
      uncles[1].header == forks[1].header

  test "selectUncles applies max_uncles of the era of the slot of the block":
    # Era 1 starts at slot 200 and permits 2 uncles. Era 0 permits 4.
    let
      eras = twoErasWith:
        record.cryptarchia.maxUncles = 2
      validGenesisTx = testValidGenesisTx()
      genesis = createGenesisBlock(validGenesisTx)
      gBlock = initGenesisBlock(validGenesisTx)
    var chain = initTestChain(
      genesis, securityParam = 10, uncleWindowSlots = 20, eras = eras)
    chain.switchToOnline()

    # Chain: genesis(0) -> b1(190) -> b2(194). Three forks off b1, at slots
    # 191, 192 and 193.
    let
      b1 = childBlock(gBlock.header, blockId(gBlock.header), 190, [])
      b2 = childBlock(b1.header, blockId(b1.header), 194, [])
      forks = [
        childBlock(b1.header, blockId(b1.header), 191, [], tag = 1),
        childBlock(b1.header, blockId(b1.header), 192, [], tag = 2),
        childBlock(b1.header, blockId(b1.header), 193, [], tag = 3)]
    for blk in [b1, b2, forks[0], forks[1], forks[2]]:
      check chain.tryApplyBlock(blk).isOk

    template selectAt(slot: uint64): seq[SignedHeader] =
      selectUncles(
        chain.consensus, chain.blockStore, chain.ledger,
        blockId(b2.header), SlotNumber(slot))
    check:
      selectAt(199).len == 3
      selectAt(200).len == 2

  test "selectUncles returns no uncle when max_uncles is 0":
    let
      eras = testErasWith:
        record.cryptarchia.maxUncles = 0
      validGenesisTx = testValidGenesisTx()
      genesis = createGenesisBlock(validGenesisTx)
      gBlock = initGenesisBlock(validGenesisTx)
    var chain = initTestChain(
      genesis, securityParam = 10, uncleWindowSlots = 20, eras = eras)
    chain.switchToOnline()

    # Chain: genesis(0) -> b1(1) -> b2(5), and one fork off b1 at slot 2.
    let
      b1 = childBlock(gBlock.header, blockId(gBlock.header), 1, [])
      b2 = childBlock(b1.header, blockId(b1.header), 5, [])
      fork = childBlock(b1.header, blockId(b1.header), 2, [], tag = 1)
    for blk in [b1, b2, fork]:
      check chain.tryApplyBlock(blk).isOk
    check selectUncles(
      chain.consensus, chain.blockStore, chain.ledger,
      blockId(b2.header), SlotNumber(10)).len == 0

  test "windowStart is inclusive for parent slots and excludes older parents":
    let
      validGenesisTx = testValidGenesisTx()
      genesis = createGenesisBlock(validGenesisTx)
      gBlock = initGenesisBlock(validGenesisTx)
    var chain = initTestChain(genesis, securityParam = 10, uncleWindowSlots = 6)
    chain.switchToOnline()

    # Propose at slot 10 with window 6 -> windowStart = 4.
    # bOld (slot 3) is just outside the window, even though uFromOld has slot 5 >= windowStart.
    # bEdge (slot 4 == windowStart) is inside the window, so uFromEdge (slot 5) is selected.
    let
      bOld = childBlock(gBlock.header, blockId(gBlock.header), 3, [])
      uFromOld = childBlock(bOld.header, blockId(bOld.header), 5, [], tag = 1)
      bEdge = childBlock(bOld.header, blockId(bOld.header), 4, [])
      uFromEdge = childBlock(bEdge.header, blockId(bEdge.header), 5, [], tag = 2)
      bTip = childBlock(bEdge.header, blockId(bEdge.header), 8, [])
    for blk in [bOld, uFromOld, bEdge, uFromEdge, bTip]:
      check chain.tryApplyBlock(blk).isOk

    let uncles = selectUncles(
      chain.consensus, chain.blockStore, chain.ledger,
      blockId(bTip.header), SlotNumber(10))
    check:
      uncles.len == 1
      uncles[0].header == uFromEdge.header

{.pop.}
