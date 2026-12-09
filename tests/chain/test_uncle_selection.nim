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

suite "chain/uncle_selection":
  test "selectUncles orders by (parentSlot, uncleSlot, blockId), deduplicates slots, and caps at MaxUncles":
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
      # Forks off b2 (parentSlot = 4): slots 5, 6, 8 (3 candidates -> 5th overall hits MaxUncles=4 cap)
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
      uncles.len == MaxUncles
      uncles[0].header == smallerSlot2
      uncles[1].header == uSlot3.header
      uncles[2].header == uSlot5.header
      uncles[3].header == uSlot6.header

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
