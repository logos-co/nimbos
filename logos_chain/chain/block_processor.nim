# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Queue-driven owner of the only `Chain`. Applies one block per event-loop turn.

{.push raises: [], gcsafe.}

import
  std/tables,
  chronicles,
  chronos,
  stew/byteutils,
  ./chain

export chain

logScope:
  topics = "block_processor"

const IdleTimeout = 10.milliseconds
  ## Upper bound on the wait for an idle event loop between two blocks.

type
  InFlightKey = Hash32

  BlockApplyResult = Result[void, BlockApplyError]
  BlockApplyFuture* = Future[BlockApplyResult].Raising([CancelledError])

  BlockEntryKind {.pure.} = enum
    SyncIncoming
    GossipIncoming
    PromotedOrphan

  BlockEntry = ref object
    queueTick: Moment
    resfut: Opt[BlockApplyFuture]
    case kind: BlockEntryKind
    of BlockEntryKind.SyncIncoming:
      blk: Block
    of BlockEntryKind.GossipIncoming, BlockEntryKind.PromotedOrphan:
      admittedBlk: AdmittedBlock

  BlockProcessor* = ref object
    chain: Chain
    blockQueue: AsyncQueue[BlockEntry]
    inFlight: Table[InFlightKey, BlockEntry]
    loopFut: Future[void].Raising([CancelledError])
    orphanEvent*: AsyncEvent

template inFlightKey*(id: BlockId, sig: Ed25519Signature): InFlightKey =
  ## Fast 32-byte in-flight key folding BlockId with both 32-byte halves of the
  ## Ed25519 signature (R xor S). Avoids crypto hashing overhead (~1.7ns vs ~220ns)
  ## while preserving ~252-bit Ed25519 signature entropy (collision probability
  ## ~2^-252, matching a 256-bit cryptographic hash's 2^-256) so invalid blocks
  ## with junk signatures cannot lock out valid blocks.
  ##
  ## Invariant: This key is collision-free across differing bodies only because
  ## every inserted entry (addBlock, addProposalBlock, enqueueOrphanBlock) has its
  ## body bound to header.bodyRoot before taking an in-flight slot. Two copies
  ## with the same (blockId, signature) therefore commit to the exact same body bytes.
  var res {.noinit.}: InFlightKey
  for i in 0 ..< 32:
    res[i] = id[i] xor sig.data[i] xor sig.data[32 + i]
  res

func new*(T: type BlockProcessor, chain: sink Chain): T =
  T(
    chain: chain,
    blockQueue: newAsyncQueue[BlockEntry](),
    orphanEvent: newAsyncEvent(),
  )

func consensus*(bp: BlockProcessor): ConsensusState =
  bp.chain.consensus

func blockStore*(bp: BlockProcessor): BlockStore =
  bp.chain.blockStore

func orphanPool*(bp: BlockProcessor): OrphanPool =
  bp.chain.orphanPool

func ledger*(bp: BlockProcessor): lent Ledger[BlockId] =
  bp.chain.ledger

func mempool*(bp: BlockProcessor): Mempool =
  bp.chain.mempool

proc currentWallclockSlot*(bp: BlockProcessor): SlotNumber =
  bp.chain.currentWallclockSlot()

proc switchToOnline*(bp: BlockProcessor) =
  ## Transitions the underlying chain from Bootstrap to Online fork choice rule.
  ## Once online, LIB advancement becomes active and canonical states older than LIB are pruned.
  bp.chain.switchToOnline()

func running*(bp: BlockProcessor): bool =
  bp.loopFut != nil and not bp.loopFut.finished

type
  BlockPrecheck* {.pure.} = enum
    Admissible
    AlreadyApplied
    Unviable

func checkDeduplication*(
    bp: BlockProcessor, id: BlockId, sig: Ed25519Signature
): Result[void, BlockApplyErrorKind] =
  let key = inFlightKey(id, sig)
  if key in bp.inFlight:
    return err(BlockApplyErrorKind.InFlight)
  if bp.consensus.hasBlock(id):
    return err(BlockApplyErrorKind.AlreadyApplied)
  if bp.chain.orphanPool.hasOrphan(id):
    return err(BlockApplyErrorKind.OrphanAlreadyBuffered)
  ok()

func precheckBlock*(
    bp: BlockProcessor,
    blk: Block,
    id: BlockId,
): BlockPrecheck =
  bp.checkDeduplication(id, blk.signature).isOkOr:
    case error
    of BlockApplyErrorKind.InFlight:
      # Unanchored orphan proposals enter inFlight before processBlock moves them
      # to orphanPool, so still enforce rejection and ParentPresent topology below.
      discard
    of BlockApplyErrorKind.AlreadyApplied:
      let h = bp.consensus.blockHeight(id).valueOr:
        return BlockPrecheck.Unviable
      if h <= bp.consensus.latestImmutable.height:
        return BlockPrecheck.Unviable
      return BlockPrecheck.AlreadyApplied
    else:
      return BlockPrecheck.Unviable
  if bp.orphanPool.isRejected(id) or bp.orphanPool.isRejected(blk.header.parentBlock):
    return BlockPrecheck.Unviable
  let status = checkTopology(blk.header, bp.consensus, bp.ledger).valueOr:
    return BlockPrecheck.Unviable
  case status
  of TopologyStatus.ParentPresent:
    BlockPrecheck.Admissible
  of TopologyStatus.Orphan:
    BlockPrecheck.Unviable

proc enqueueIncoming(
    bp: BlockProcessor,
    entry: BlockEntry,
    id: BlockId,
    sig: Ed25519Signature,
): BlockApplyFuture =
  let resfut = BlockApplyFuture.init("BlockProcessor.addBlock")
  if not bp.running:
    resfut.cancelSoon()
    return resfut

  bp.checkDeduplication(id, sig).isOkOr:
    resfut.complete(BlockApplyResult.err(BlockApplyError(kind: error)))
    return resfut

  let key = inFlightKey(id, sig)
  entry.resfut = Opt.some(resfut)
  entry.queueTick = Moment.now()
  bp.inFlight[key] = entry
  try:
    bp.blockQueue.addLastNoWait(entry)
  except AsyncQueueFullError:
    bp.inFlight.del(key)
    raiseAssert "unbounded queue cannot be full"
  resfut

proc addBlock*(
    bp: BlockProcessor,
    blk: Block,
    id: BlockId,
): BlockApplyFuture =
  ## Queue `blk` from sync. The future completes with the apply result, or is cancelled
  ## when the loop is not running. Cancelling it does not dequeue the block.
  if not blk.bodyMatchesHeader:
    let fut = BlockApplyFuture.init("addBlock.invalidBody")
    fut.complete(BlockApplyResult.err(BlockApplyError(kind: BlockApplyErrorKind.InvalidStructure)))
    return fut
  let sig = blk.signature
  bp.enqueueIncoming(
    BlockEntry(kind: BlockEntryKind.SyncIncoming, blk: blk),
    id, sig,
  )

proc addProposalBlock*(
    bp: BlockProcessor,
    admittedBlk: AdmittedBlock,
    id: BlockId,
): BlockApplyFuture =
  ## Queue a proposal from gossip that `admitProposal` admitted. The future completes with the
  ## apply result, or is cancelled when the loop is not running. Cancelling it does not dequeue
  ## the proposal.
  let sig = admittedBlk.signature
  bp.enqueueIncoming(
    BlockEntry(kind: BlockEntryKind.GossipIncoming, admittedBlk: admittedBlk),
    id, sig,
  )

proc enqueueOrphanBlock(bp: BlockProcessor, child: AdmittedBlock) =
  let
    childId = blockId(header(child))
    key = inFlightKey(childId, child.signature)
  var stolenResfut = Opt.none(BlockApplyFuture)

  bp.inFlight.withValue(key, existing):
    # A sync or gossip copy is queued — supersede it and steal its caller future.
    if existing[].kind in {BlockEntryKind.SyncIncoming, BlockEntryKind.GossipIncoming}:
      stolenResfut = existing[].resfut
      existing[].resfut = Opt.none(BlockApplyFuture)

  let entry = BlockEntry(
    kind: BlockEntryKind.PromotedOrphan,
    queueTick: Moment.now(),
    admittedBlk: child,
    resfut: stolenResfut,
  )
  bp.inFlight[key] = entry
  try:
    bp.blockQueue.addFirstNoWait(entry)
  except AsyncQueueFullError:
    bp.inFlight.del(key)
    raiseAssert "unbounded queue cannot be full"

proc processBlock(bp: BlockProcessor, entry: BlockEntry) =
  if entry.kind in {BlockEntryKind.SyncIncoming, BlockEntryKind.GossipIncoming} and entry.resfut.isNone:
    return

  let (id, key) = case entry.kind
    of BlockEntryKind.SyncIncoming:
      let i = blockId(header(entry.blk))
      (i, inFlightKey(i, entry.blk.signature))
    of BlockEntryKind.GossipIncoming, BlockEntryKind.PromotedOrphan:
      let i = blockId(header(entry.admittedBlk))
      (i, inFlightKey(i, entry.admittedBlk.signature))
  defer:
    bp.inFlight.del(key)

  let
    startTick = Moment.now()
    res = case entry.kind
      of BlockEntryKind.SyncIncoming: bp.chain.tryApplyBlock(entry.blk)
      of BlockEntryKind.GossipIncoming: bp.chain.tryApplyProposalBlock(entry.admittedBlk)
      of BlockEntryKind.PromotedOrphan: bp.chain.tryApplyPromotedOrphan(entry.admittedBlk)
    applyDur = Moment.now() - startTick
    queueDur = startTick - entry.queueTick

  res.isOkOr:
    case entry.kind
    of BlockEntryKind.SyncIncoming:
      debug "Block rejected",
        id = toHex(id), slot = header(entry.blk).slot,
        src = "Sync", queueDur, applyDur, err = error.kind
    of BlockEntryKind.GossipIncoming:
      debug "Proposal rejected",
        id = toHex(id), slot = header(entry.admittedBlk).slot,
        src = "Gossip", queueDur, applyDur, err = error.kind
    of BlockEntryKind.PromotedOrphan:
      debug "Promoted orphan rejected",
        id = toHex(id), slot = header(entry.admittedBlk).slot,
        queueDur, applyDur, err = error.kind
    # Spec: [Cryptarchia Bootstrapping & Synchronization § Listening for New Blocks]
    # https://github.com/logos-co/logos-lips/blob/663ae35d59d834784dd086cc5f14ec35e8dbecf5/docs/blockchain/raw/cryptarchia-v1-bootstr-sync.md#L198-L226
    # Only blocks received while listening for new blocks (gossip) trigger orphan sync.
    if error.kind == BlockApplyErrorKind.OrphanBuffered and
        entry.kind == BlockEntryKind.GossipIncoming:
      bp.orphanEvent.fire()
    let fut = entry.resfut.valueOr:
      return
    fut.complete(BlockApplyResult.err(error))
    return

  for child in bp.chain.orphanPool.takeChildren(id):
    bp.enqueueOrphanBlock(child)

  case entry.kind
  of BlockEntryKind.SyncIncoming:
    debug "Block applied",
      id = toHex(id), slot = header(entry.blk).slot,
      src = "Sync", queueDur, applyDur
  of BlockEntryKind.GossipIncoming:
    debug "Proposal applied",
      id = toHex(id), slot = header(entry.admittedBlk).slot,
      src = "Gossip", queueDur, applyDur
  of BlockEntryKind.PromotedOrphan:
    debug "Promoted orphan applied",
      id = toHex(id), slot = header(entry.admittedBlk).slot,
      queueDur, applyDur
  let fut = entry.resfut.valueOr:
    return
  fut.complete(BlockApplyResult.ok())

proc runQueueProcessingLoop(bp: BlockProcessor) {.async: (raises: [CancelledError]).} =
  while true:
    # One block per turn; networking shares the thread. The timeout caps the
    # wait when the network never goes idle.
    let idleTick = Moment.now()
    discard await idleAsync().withTimeout(IdleTimeout)
    # TODO nim-metrics histogram
    debug "Idle wait before block", idleDur = Moment.now() - idleTick
    bp.processBlock(await bp.blockQueue.popFirst())

proc start*(bp: BlockProcessor) =
  doAssert bp.loopFut == nil, "block processor already started"
  bp.loopFut = bp.runQueueProcessingLoop()

proc stop*(bp: BlockProcessor) {.async: (raises: []).} =
  ## Cancel the loop and cancel queued futures.
  if bp.loopFut == nil:
    return
  await bp.loopFut.cancelAndWait()
  bp.loopFut = nil
  for entry in bp.blockQueue.items:
    if entry.resfut.isSome:
      entry.resfut.get().cancelSoon()
  bp.blockQueue.clear()
  bp.inFlight.clear()

{.pop.}
