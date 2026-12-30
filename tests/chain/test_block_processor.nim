# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/sequtils,
  chronos/unittest2/asynctests,
  results,
  libp2p/protocols/pubsub/pubsub,
  ../testutil,
  ../logos_chain/sync/helpers,
  ../../logos_chain/chain/block_processor,
  ../../logos_chain/chain/gossip_processor

template addBlock(
    bp: BlockProcessor, blk: Block
): BlockApplyFuture =
  bp.addBlock(blk, blockId(header(blk)))

template addProposalBlock(
    bp: BlockProcessor, proposal: Proposal
): BlockApplyFuture =
  bp.addProposalBlock(
    admitProposal(proposal, bp.mempool).expect("proposal admits"),
    blockId(proposal.header))

proc initZeroFeeTestChain(genesis: ValidBlock): Chain =
  ## Test chain whose genesis state charges no fees, so a block can carry txs.
  var chain = initTestChain(genesis)
  let gid = blockId(genesis.header)
  var s = chain.ledger.state(gid).get()
  s.feeMarket.executionBaseFee = 0
  s.feeMarket.storageGasPrice = 0
  chain.ledger.commitUpdate(gid, s)
  chain

suite "chain/block_processor":
  setup:
    let
      genesisBlk = createGenesisBlock(testValidGenesisTx())
      gid = blockId(genesisBlk.header)
      chain = initTestChain(genesisBlk)

  asyncTest "addBlock applies a child of genesis and completes ok":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        r = await bp.addBlock(b1)
      check:
        r.isOk
        bp.consensus.canonicalTip.id == blockId(b1.header)
        bp.ledger.state(blockId(b1.header)).isSome

  asyncTest "addBlock on an applied block completes with AlreadyApplied":
    withProcessor(chain):
      let b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
      check (await bp.addBlock(b1)).isOk
      let r = await bp.addBlock(b1)
      check r.isErr and r.error.kind == BlockApplyErrorKind.AlreadyApplied

  asyncTest "addBlock on a buffered orphan completes immediately with OrphanAlreadyBuffered":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        b2 = childBlock(b1.header, blockId(b1.header), SlotNumber(2), [])
      # Buffer b2 as orphan
      check:
        (await bp.addBlock(b2)).error.kind == BlockApplyErrorKind.OrphanBuffered
        chain.orphanPool.hasOrphan(blockId(b2.header))
      # Ingesting duplicate b2 while in orphanPool returns OrphanAlreadyBuffered immediately
      let fDup = bp.addBlock(b2)
      check:
        fDup.finished
        (await fDup).error.kind == BlockApplyErrorKind.OrphanAlreadyBuffered

  asyncTest "buffering an orphan triggers bp.orphanEvent only for gossip source":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        b2 = childBlock(b1.header, blockId(b1.header), SlotNumber(2), [])
        b3 = childBlock(b2.header, blockId(b2.header), SlotNumber(3), [])
        p2 = Proposal(header: b2.header, references: default(References), signature: b2.signature)

      check:
        # Non-gossip source (Sync) buffers orphan without triggering orphanEvent
        not bp.orphanEvent.isSet
        (await bp.addBlock(b3)).error.kind == BlockApplyErrorKind.OrphanBuffered
        not bp.orphanEvent.isSet
        # Gossip source buffers orphan directly and triggers orphanEvent
        bp.processProposal(p2, getRandomPeerId()) == ValidationResult.Ignore
        bp.orphanPool.hasOrphan(blockId(p2.header))
        bp.orphanEvent.isSet

  asyncTest "addBlock deduplicates in-flight blocks immediately":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        f1 = bp.addBlock(b1)
        f2 = bp.addBlock(b1)
      check:
        f2.finished
        (await f2).error.kind == BlockApplyErrorKind.InFlight
        (await f1).isOk

  test "inFlightKey distinguishes variations in R, S, and BlockId":
    let
      b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
      id1 = blockId(b1.header)
      id2 = blockId(genesisBlk.header)
    var
      sigR = b1.signature
      sigS = b1.signature
    sigR.data[10] = sigR.data[10] xor 0xaa'u8
    sigS.data[42] = sigS.data[42] xor 0x55'u8

    let
      keyBase = inFlightKey(id1, b1.signature)
      keyR = inFlightKey(id1, sigR)
      keyS = inFlightKey(id1, sigS)
      keyId2 = inFlightKey(id2, b1.signature)

    check:
      keyBase != keyR
      keyBase != keyS
      keyR != keyS
      keyBase != keyId2

  asyncTest "addBlock with different signatures for the same header do not lock each other out":
    withProcessor(chain):
      # 1. Tamper R-half (byte index < 32)
      var badB1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
      badB1.signature.data[0] = badB1.signature.data[0] xor 0xff'u8
      let fBad = bp.addBlock(badB1)

      # 2. Tamper S-half (byte index >= 32)
      var badB1_S = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
      badB1_S.signature.data[45] = badB1_S.signature.data[45] xor 0xff'u8
      let
        fBad_S = bp.addBlock(badB1_S)
        # 3. Legitimate block with valid signature is queued without InFlight collision
        goodB1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        id1 = blockId(goodB1.header)
      check:
        bp.checkDeduplication(id1, badB1.signature).error == BlockApplyErrorKind.InFlight
        bp.checkDeduplication(id1, badB1_S.signature).error == BlockApplyErrorKind.InFlight
        bp.checkDeduplication(id1, goodB1.signature).isOk

      let fGood = bp.addBlock(goodB1)

      check:
        (await fBad).error.kind == BlockApplyErrorKind.InvalidStructure
        (await fBad_S).error.kind == BlockApplyErrorKind.InvalidStructure
        (await fGood).isOk
        bp.consensus.canonicalTip.id == id1

  asyncTest "queue is FIFO":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        b2 = childBlock(b1.header, blockId(b1.header), SlotNumber(2), [])
        f2 = bp.addBlock(b2)
        f1 = bp.addBlock(b1)
      check:
        not f1.finished
        not f2.finished
        (await f2).error.kind == BlockApplyErrorKind.OrphanBuffered
        (await f1).isOk
        # b2 is promoted asynchronously across event-loop turns
        waitUntil(bp.consensus.hasBlock(blockId(b2.header)))
        bp.consensus.canonicalTip.id == blockId(b2.header)
        (await bp.addBlock(b2)).error.kind == BlockApplyErrorKind.AlreadyApplied

  asyncTest "orphan cascade yields cooperatively between each promoted orphan":
    withProcessor(chain):
      var
        blocks = newSeqOfCap[Block](6)
        parentHdr = genesisBlk.header
        parentId = gid
      for slot in 1 .. 6:
        let blk = childBlock(parentHdr, parentId, SlotNumber(slot), [])
        blocks.add blk
        parentHdr = blk.header
        parentId = blockId(blk.header)

      # Buffer blocks 2..5 as orphans first
      for i in 1 .. 5:
        check (await bp.addBlock(blocks[i])).error.kind ==
          BlockApplyErrorKind.OrphanBuffered
      check chain.orphanPool.len == 5

      # Start background ticker to count event loop yields
      var ticksWhileBusy = 0
      let lastId = blockId(blocks[5].header)
      proc ticker() {.async: (raises: [CancelledError]).} =
        while true:
          await sleepAsync(0.milliseconds)
          if not bp.consensus.hasBlock(lastId):
            inc ticksWhileBusy
      let tickerFut = ticker()

      # Ingest parent block 0 -> triggers cascade promotion of blocks 1..5
      check (await bp.addBlock(blocks[0])).isOk

      # Wait for all orphans to be promoted
      check waitUntil(bp.consensus.hasBlock(lastId))

      await tickerFut.cancelAndWait()
      for b in blocks:
        check bp.consensus.hasBlock(blockId(b.header))
      check:
        bp.consensus.canonicalTip.id == lastId
        chain.orphanPool.len == 0
        # Verify cooperative yielding occurred between orphan promotions
        ticksWhileBusy >= 4

  asyncTest "failing promoted orphan prunes waiting descendants asynchronously":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(2), [])
        id1 = blockId(b1.header)
        # b2 has slot 2 == parent slot 2 -> passes stateless checks, but fails on promotion
        b2 = childBlock(b1.header, id1, SlotNumber(2), [])
        id2 = blockId(b2.header)
        b3 = childBlock(b2.header, id2, SlotNumber(3), [])
        id3 = blockId(b3.header)
        b4 = childBlock(b3.header, id3, SlotNumber(4), [])
        id4 = blockId(b4.header)

      # Buffer b4, b3, b2 as orphans
      check:
        (await bp.addBlock(b4)).error.kind == BlockApplyErrorKind.OrphanBuffered
        (await bp.addBlock(b3)).error.kind == BlockApplyErrorKind.OrphanBuffered
        (await bp.addBlock(b2)).error.kind == BlockApplyErrorKind.OrphanBuffered
        chain.orphanPool.len == 3
        # Ingest parent b1 -> triggers promotion of b2 which fails and prunes b3, b4
        (await bp.addBlock(b1)).isOk
        # Allow event loop to process the promoted orphan failure and prune descendants
        waitUntil(chain.orphanPool.len == 0)
        bp.consensus.hasBlock(id1)
        not bp.consensus.hasBlock(id2)
        not bp.consensus.hasBlock(id3)
        not bp.consensus.hasBlock(id4)

  asyncTest "loop yields to other tasks between blocks":
    withProcessor(chain):
      var
        blocks = newSeqOfCap[Block](16)
        parentHdr = genesisBlk.header
        parentId = gid
      for slot in 1 .. 16:
        let blk = childBlock(parentHdr, parentId, SlotNumber(slot), [])
        blocks.add blk
        parentHdr = blk.header
        parentId = blockId(blk.header)

      # `popFirst` on a non-empty queue returns a finished future, and `await`
      # on a finished future does not return to `poll`. Without the `idleAsync`
      # line the whole queue drains inside one callback and the ticker never
      # runs while results are pending. With it, each poll pass promotes one
      # idler after due timers, so the ticker fires at least once per block
      # and in practice about every second poll pass. Expect a count near 23.
      let futs = blocks.mapIt(bp.addBlock(it))
      var ticksWhileBusy = 0
      proc ticker() {.async: (raises: [CancelledError]).} =
        while true:
          await sleepAsync(0.milliseconds)
          if not futs.allIt(it.finished):
            inc ticksWhileBusy
      let tickerFut = ticker()

      await allFutures(futs)
      await tickerFut.cancelAndWait()
      check:
        futs.allIt(it.read().isOk)
        ticksWhileBusy >= blocks.len - 1

  asyncTest "a rejected block does not stall the loop":
    withProcessor(chain):
      var fakeParentId: BlockId
      fakeParentId[0] = 7
      let
        orphan = childBlock(genesisBlk.header, fakeParentId, SlotNumber(1), [])
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
      discard bp.addBlock(orphan)
      check:
        (await bp.addBlock(b1)).isOk
        not bp.consensus.hasBlock(blockId(orphan.header))

  asyncTest "error kinds: OrphanBuffered and InvalidStructure":
    withProcessor(chain):
      var fakeParentId: BlockId
      fakeParentId[0] = 7
      let
        orphan = childBlock(genesisBlk.header, fakeParentId, SlotNumber(1), [])
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        # Same slot as its parent, but above the LIB slot so the fork gate
        # does not fire first.
        stale = childBlock(b1.header, blockId(b1.header), SlotNumber(1), [])
      check:
        (await bp.addBlock(orphan)).error.kind ==
          BlockApplyErrorKind.OrphanBuffered
        (await bp.addBlock(b1)).isOk
        (await bp.addBlock(stale)).error.kind ==
          BlockApplyErrorKind.InvalidStructure

  asyncTest "addProposalBlock applies an admitted child of genesis":
    withProcessor(chain):
      let
        b1 = childValidBlock(genesisBlk.header, gid, SlotNumber(1), [])
        p1 = Proposal(header: b1.header, references: default(References), signature: b1.signature)
        r = await bp.addProposalBlock(p1)
      check:
        r.isOk
        bp.consensus.canonicalTip.id == blockId(p1.header)
        bp.ledger.state(blockId(p1.header)).isSome

  asyncTest "processProposal ignores an unresolved reference without taking an in-flight slot":
    # Guard: the only test that maps an unresolved reference to Ignore.
    withProcessor(chain):
      let
        p = childProposal(genesisBlk.header, gid, SlotNumber(1), [minimalValidSignedTx()])
        id = blockId(p.header)
      check:
        bp.processProposal(p, getRandomPeerId()) == ValidationResult.Ignore
        bp.checkDeduplication(id, p.signature).isOk

  asyncTest "an admitted proposal applies after its transaction leaves the mempool":
    # Guard: apply uses the transactions that the gate resolved. A second
    # mempool read would miss the removed transaction.
    let zeroFeeChain = initZeroFeeTestChain(genesisBlk)
    withProcessor(zeroFeeChain):
      let
        tx = validSignedTxWithOps(1, 1)
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        p = childProposal(b1.header, blockId(b1.header), SlotNumber(2), [tx])
        id = blockId(p.header)
      check:
        (await bp.addBlock(b1)).isOk
        bp.mempool.add(tx, SlotNumber(0))
      let admittedBlk = admitProposal(p, bp.mempool).expect("proposal admits")
      bp.mempool.remove(tx.hash, moveToGrace = false)
      check:
        (await bp.addProposalBlock(admittedBlk, id)).isOk
        bp.consensus.canonicalTip.id == id

  asyncTest "processProposal rejects a body over MaxBlockSize":
    withProcessor(chain):
      let
        tx = createValidTxForTest(mkSizedTx(MaxBlockSize + 1))
        p = childProposal(genesisBlk.header, gid, SlotNumber(1), [tx])
      check:
        bp.mempool.add(tx, SlotNumber(0))
        bp.processProposal(p, getRandomPeerId()) == ValidationResult.Reject
        bp.checkDeduplication(blockId(p.header), p.signature).isOk

  asyncTest "processProposal rejects a zero parent above slot 0":
    # Guard: the header rules run before the topology check, which gives an
    # Ignore for a zero parent.
    withProcessor(chain):
      let p = childProposal(genesisBlk.header, default(BlockId), SlotNumber(1), [])
      check bp.processProposal(p, getRandomPeerId()) == ValidationResult.Reject

  asyncTest "stop ends the loop and cancels later addBlock calls":
    withProcessor(chain):
      check bp.running
      await bp.stop()
      check not bp.running
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        f = bp.addBlock(b1)
      check waitUntil(f.cancelled())

  asyncTest "cascaded orphan promotions apply multiple levels of buffered orphans":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        id1 = blockId(b1.header)
        b2 = childBlock(b1.header, id1, SlotNumber(2), [])
        id2 = blockId(b2.header)
        b3 = childBlock(b2.header, id2, SlotNumber(3), [])
        id3 = blockId(b3.header)
        # Queue b2 and b3 as orphans
        f3 = bp.addBlock(b3)
        f2 = bp.addBlock(b2)
      check:
        (await f3).error.kind == BlockApplyErrorKind.OrphanBuffered
        (await f2).error.kind == BlockApplyErrorKind.OrphanBuffered

      # Ingest root b1
      let f1 = bp.addBlock(b1)
      check:
        (await f1).isOk
        # Both b2 and b3 are promoted and applied
        waitUntil(bp.consensus.hasBlock(id3))
        bp.consensus.hasBlock(id1)
        bp.consensus.hasBlock(id2)
        bp.consensus.hasBlock(id3)
        chain.orphanPool.len == 0

  asyncTest "promoted orphan supersedes pending raw incoming block in queue and fulfills its future":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        id1 = blockId(b1.header)
        b2 = childBlock(b1.header, id1, SlotNumber(2), [])
        id2 = blockId(b2.header)
        # 1. Queue b1 first (it sits at front of queue)
        f1 = bp.addBlock(b1)
        # 2. Queue raw b2 next (it sits behind b1 in queue as RawIncoming)
        fRawB2 = bp.addBlock(b2)
      check not fRawB2.finished

      # 3. Buffer admitted copy of b2 in orphanPool before b1 finishes processing
      let
        status = checkTopology(b2.header, bp.consensus, bp.ledger).get()
        admittedB2 = admitBlock(b2).get()
      check:
        status == TopologyStatus.Orphan
        chain.orphanPool.addOrphan(admittedB2)
        # 4. Awaiting f1 allows event loop to process b1, which promotes admittedB2 from orphanPool.
        # The promoted orphan supersedes the queued raw b2, steals fRawB2, and applies.
        (await f1).isOk

      # 5. The stolen caller future fRawB2 completes with ok()
      let resRawB2 = await fRawB2
      check:
        resRawB2.isOk
        bp.consensus.hasBlock(id1)
        bp.consensus.hasBlock(id2)
        chain.orphanPool.len == 0

  asyncTest "promoted orphan failing validation completes stolen caller future with error":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(2), [])
        id1 = blockId(b1.header)
        # b2 has slot 2 == parent b1 slot 2 -> passes Tiers 0-2 (isOrphan), but fails Tier 3 on promotion
        b2 = childBlock(b1.header, id1, SlotNumber(2), [])
        id2 = blockId(b2.header)
        f1 = bp.addBlock(b1)
        fRawB2 = bp.addBlock(b2)
      check not fRawB2.finished

      let
        status = checkTopology(b2.header, bp.consensus, bp.ledger).get()
        admittedB2 = admitBlock(b2).get()
      check:
        status == TopologyStatus.Orphan
        chain.orphanPool.addOrphan(admittedB2)
        (await f1).isOk

      # Promoted b2 fails validation and completes the stolen future fRawB2 with an error
      let resRawB2 = await fRawB2
      check:
        resRawB2.isErr
        not bp.consensus.hasBlock(id2)
        chain.orphanPool.len == 0

  asyncTest "processProposal with tampered references rejects and does not suppress genuine proposal":
    withProcessor(chain):
      let
        b = childValidBlock(genesisBlk.header, gid, SlotNumber(1), [])
        p = Proposal(header: b.header, references: default(References), signature: b.signature)
        id = blockId(p.header)
        peer = getRandomPeerId()
        sm = minimalValidSignedTx()

      check bp.mempool.add(sm, SlotNumber(0))
      var pBad = p
      pBad.references = References(@[txReference(sm.hash)])

      # 1. pBad is rejected immediately at gossip gate
      check:
        bp.processProposal(pBad, peer) == ValidationResult.Reject
        # 2. In-flight / dedup table was not polluted
        bp.checkDeduplication(id, p.signature).isOk
        # 3. Genuine proposal is accepted at gossip gate and applied
        bp.processProposal(p, peer) == ValidationResult.Accept
        waitUntil(bp.consensus.canonicalTip.id == id)

  asyncTest "processProposal with tampered uncle headers rejects and does not suppress genuine proposal":
    withProcessor(chain):
      let
        b = childValidBlock(genesisBlk.header, gid, SlotNumber(1), [])
        p = Proposal(header: b.header, references: default(References), signature: b.signature)
        id = blockId(p.header)
        peer = getRandomPeerId()

      var
        pBad = p
        uHdr: Header
      uHdr.bedrockVersion = ExpectedBedrockVersion
      pBad.uncleHeaders = UncleHeaders(@[SignedHeader(header: uHdr, signature: default(Ed25519Signature))])

      check:
        bp.processProposal(pBad, peer) == ValidationResult.Reject
        bp.checkDeduplication(id, p.signature).isOk
        bp.processProposal(p, peer) == ValidationResult.Accept
        waitUntil(bp.consensus.canonicalTip.id == id)

  asyncTest "addBlock with tampered txs does not suppress a genuine copy":
    withProcessor(chain):
      let
        b = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        id = blockId(b.header)

      var bBad = b
      bBad.txs = BlockTxs(@[minimalHashedSignedTx()])

      let badFut = bp.addBlock(bBad, id)
      check:
        badFut.completed
        badFut.value.isErr
        badFut.value.error.kind == BlockApplyErrorKind.InvalidStructure
        bp.checkDeduplication(id, b.signature).isOk

      let goodFut = bp.addBlock(b, id)
      check:
        (await goodFut).isOk
        bp.consensus.canonicalTip.id == id

  asyncTest "processProposal rejects a slot that is not after the parent slot":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(2), [])
        p = childProposal(b1.header, blockId(b1.header), SlotNumber(1), [])
      check:
        (await bp.addBlock(b1)).isOk
        bp.processProposal(p, getRandomPeerId()) == ValidationResult.Reject

  asyncTest "processProposal ignores an unviable fork before the signature check":
    # Guard: the topology check runs before the signature check. The signature
    # is bad, so without that order the verdict would be Reject.
    withProcessor(chain):
      bp.switchToOnline()
      let
        a1 = childBlock(genesisBlk.header, gid, SlotNumber(2), [])
        idA1 = blockId(a1.header)
        a2 = childBlock(a1.header, idA1, SlotNumber(4), [])
        a3 = childBlock(a2.header, blockId(a2.header), SlotNumber(5), [])
        a4 = childBlock(a3.header, blockId(a3.header), SlotNumber(6), [])
      for blk in [a1, a2, a3, a4]:
        check (await bp.addBlock(blk)).isOk
      check bp.consensus.latestImmutable.id == blockId(a3.header)

      # A child of a1 forks below the immutable block a3.
      var p = childProposal(a1.header, idA1, SlotNumber(7), [])
      p.signature.data[0] = p.signature.data[0] xor 1
      check bp.processProposal(p, getRandomPeerId()) == ValidationResult.Ignore

  asyncTest "processProposal rejects a bad signature before resolving references":
    # Guard: the signature check runs before the mempool step. The tx is not
    # in the mempool, so without that check the verdict would be Ignore.
    withProcessor(chain):
      var p = childProposal(genesisBlk.header, gid, SlotNumber(1), [minimalValidSignedTx()])
      p.signature.data[0] = p.signature.data[0] xor 1
      check bp.processProposal(p, getRandomPeerId()) == ValidationResult.Reject

  asyncTest "processProposal ignores rejected proposal or parent and prunes waiting descendants":
    withProcessor(chain):
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        id1 = blockId(b1.header)
        p2 = childProposal(b1.header, id1, SlotNumber(2), [])
        id2 = blockId(p2.header)
        b3 = childBlock(p2.header, id2, SlotNumber(3), [])
        id3 = blockId(b3.header)
        p4 = childProposal(b3.header, id3, SlotNumber(4), [])
        peer = getRandomPeerId()

      bp.orphanPool.reject(id1)
      check:
        bp.orphanPool.addOrphan(admitBlock(b3).get())
        bp.orphanPool.len == 1
        bp.processProposal(p2, peer) == ValidationResult.Ignore
        bp.orphanPool.len == 0
        bp.orphanPool.isRejected(id2)
        bp.orphanPool.isRejected(id3)
        bp.processProposal(p2, peer) == ValidationResult.Ignore
        bp.processProposal(p4, peer) == ValidationResult.Ignore
        bp.orphanPool.isRejected(blockId(p4.header))

  asyncTest "processProposal rejects zero-stake proposal":
    let
      rejectingPol: LeaderProofVerifier = proc(
          proof: ProofOfLeadership, public: LeaderPublic): Result[bool, PolLoadError] {.
          gcsafe, raises: [].} =
        ok(false)
      polChain = initTestChain(genesisBlk, verifier = rejectingPol)
    withProcessor(polChain):
      let
        badP = childProposal(genesisBlk.header, gid, SlotNumber(1), [])
        badId = blockId(badP.header)
      check:
        bp.processProposal(badP, getRandomPeerId()) == ValidationResult.Reject
        bp.queueLen == 0
        bp.orphanPool.isRejected(badId)

  asyncTest "processProposal avoids duplicate PoL check on valid proposal":
    var polCalls = 0
    let
      countingPol: LeaderProofVerifier = proc(
          proof: ProofOfLeadership, public: LeaderPublic): Result[bool, PolLoadError] {.
          gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          inc polCalls
        ok(true)
      polChain = initTestChain(genesisBlk, verifier = countingPol)
    withProcessor(polChain):
      let
        goodP = childProposal(genesisBlk.header, gid, SlotNumber(1), [])
        goodId = blockId(goodP.header)
      check:
        bp.processProposal(goodP, getRandomPeerId()) == ValidationResult.Accept
        waitUntil(bp.consensus.canonicalTip.id == goodId)
        polCalls == 1

  asyncTest "processProposal ignores local PoL verifier error and prunes buffered descendants":
    let
      uninitPol: LeaderProofVerifier = proc(
          proof: ProofOfLeadership, public: LeaderPublic): Result[bool, PolLoadError] {.
          gcsafe, raises: [].} =
        err(PolLoadError.VkNotLoaded)
      polChain = initTestChain(genesisBlk, verifier = uninitPol)
    withProcessor(polChain):
      let
        p1 = childProposal(genesisBlk.header, gid, SlotNumber(1), [])
        id1 = blockId(p1.header)
        b2 = childBlock(p1.header, id1, SlotNumber(2), [])
        id2 = blockId(b2.header)
      check:
        bp.orphanPool.addOrphan(admitBlock(b2).get)
        bp.orphanPool.len == 1
        bp.processProposal(p1, getRandomPeerId()) == ValidationResult.Ignore
        bp.queueLen == 0
        bp.orphanPool.len == 0
        not bp.orphanPool.isRejected(id1)
        not bp.orphanPool.isRejected(id2)

  asyncTest "processProposal ignores when blockQueue is full":
    let bp = BlockProcessor.new(chain, maxQueueSize = 2)
    bp.start()
    try:
      let
        p1 = childProposal(genesisBlk.header, gid, SlotNumber(1), [])
        p2 = childProposal(genesisBlk.header, gid, SlotNumber(2), [])
        p3 = childProposal(genesisBlk.header, gid, SlotNumber(3), [])
        peer = getRandomPeerId()
      check:
        bp.processProposal(p1, peer) == ValidationResult.Accept
        bp.processProposal(p2, peer) == ValidationResult.Accept
        bp.queueLen == 2
        bp.isQueueFull
        bp.processProposal(p3, peer) == ValidationResult.Ignore
        bp.queueLen == 2
    finally:
      await bp.stop()

  asyncTest "addBlock returns QueueFull when blockQueue is full after deduplication":
    let bp = BlockProcessor.new(chain, maxQueueSize = 2)
    bp.start()
    try:
      let
        b0 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        b1 = childBlock(b0.header, blockId(b0.header), SlotNumber(2), [])
        b2 = childBlock(b0.header, blockId(b0.header), SlotNumber(3), [])
        b3 = childBlock(b0.header, blockId(b0.header), SlotNumber(4), [])
      check (await bp.addBlock(b0)).isOk
      let
        f1 = bp.addBlock(b1)
        f2 = bp.addBlock(b2)
        appliedFut = bp.addBlock(b0)
        inFlightFut = bp.addBlock(b1)
        fullFut = bp.addBlock(b3)
      check:
        bp.isQueueFull
        appliedFut.completed
        appliedFut.value.error.kind == BlockApplyErrorKind.AlreadyApplied
        inFlightFut.completed
        inFlightFut.value.error.kind == BlockApplyErrorKind.InFlight
        fullFut.completed
        fullFut.value.error.kind == BlockApplyErrorKind.QueueFull
        (await f1).isOk
        (await f2).isOk
    finally:
      await bp.stop()

  asyncTest "promoted orphans bypass full blockQueue and apply":
    let bp = BlockProcessor.new(chain, maxQueueSize = 1)
    bp.start()
    try:
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        id1 = blockId(b1.header)
        b2a = childBlock(b1.header, id1, SlotNumber(2), [])
        id2a = blockId(b2a.header)
        b2b = childBlock(b1.header, id1, SlotNumber(3), [])
        id2b = blockId(b2b.header)
      check:
        bp.orphanPool.addOrphan(admitBlock(b2a).get)
        bp.orphanPool.addOrphan(admitBlock(b2b).get)
        (await bp.addBlock(b1)).isOk
        bp.queueLen == 2
        bp.isQueueFull
        waitUntil(bp.consensus.hasBlock(id2a) and bp.consensus.hasBlock(id2b))
    finally:
      await bp.stop()

  asyncTest "processProposal returns Ignore for orphan proposals while buffering locally":
    let bp = BlockProcessor.new(chain, maxQueueSize = 1)
    bp.start()
    try:
      let
        p1 = childProposal(genesisBlk.header, gid, SlotNumber(1), [])
        bUnknown = childBlock(genesisBlk.header, gid, SlotNumber(2), [])
        pOrphan = childProposal(bUnknown.header, blockId(bUnknown.header), SlotNumber(3), [])
        orphanId = blockId(pOrphan.header)
        peer = getRandomPeerId()
      check:
        bp.processProposal(p1, peer) == ValidationResult.Accept
        bp.isQueueFull
        bp.processProposal(pOrphan, peer) == ValidationResult.Ignore
        bp.orphanPool.hasOrphan(orphanId)
        bp.orphanEvent.isSet
        bp.queueLen == 1
    finally:
      await bp.stop()

  asyncTest "queued proposal whose parent fork is pruned by LIB is rejected instead of buffered":
    withProcessor(chain):
      bp.switchToOnline()
      let
        b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
        idB1 = blockId(b1.header)
        a1 = childBlock(genesisBlk.header, gid, SlotNumber(2), [])
        idA1 = blockId(a1.header)
        a2 = childBlock(a1.header, idA1, SlotNumber(4), [])
        p2 = childProposal(b1.header, idB1, SlotNumber(7), [])
        idP2 = blockId(p2.header)
      check:
        (await bp.addBlock(b1)).isOk
        (await bp.addBlock(a1)).isOk
      let fA2 = bp.addBlock(a2)
      check:
        bp.processProposal(p2, getRandomPeerId()) == ValidationResult.Accept
        (await fA2).isOk
        bp.consensus.latestImmutable.id == idA1
        waitUntil(bp.orphanPool.isRejected(idP2))
        bp.orphanPool.len == 0
        not bp.consensus.hasBlock(idP2)

{.pop.}
