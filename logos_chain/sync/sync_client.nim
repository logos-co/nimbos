# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to these terms.

{.push raises: [], gcsafe.}

import
  std/[sequtils, sets],
  bincode,
  chronicles,
  chronos,
  libp2p/[switch, crypto/rng],
  stew/byteutils as sbyteutils,
  ../chain/block_processor,
  ./[framing, syncer_types, types]

from ../core/types import Block, BlockId, blockId
from libp2p/crypto/ed25519/ed25519 import EdPublicKeySize, toBytes

export types, block_processor, syncer_types

logScope:
  topics = "cryptarchia_sync"

const
  GetTipTimeout = 5.seconds
    ## Per-peer deadline for a `GetTip` exchange during IBD.
  DownloadStreamTimeout = 10.seconds
    ## Per-step deadline for dialing, writing, and reading each sync stream frame.
  IbdRoundDelay = 1.seconds
    ## Delay between rounds of Initial Block Download (`T_round` in spec).
  MaxTipRetries = 4
    ## Maximum exponential-backoff retries when no IBD peer returns a tip.

proc requestTip(
    syncer: Syncer,
    peer: PeerId,
): Future[Opt[GetTipResponse]] {.async: (raises: [CancelledError]).} =
  debug "IBD GetTip request", peer, protocol = syncer.chainSyncProtocol
  let wireReq =
    try:
      encode(RequestMessage(kind: rmGetTip), cryptarchiaSyncBincodeConfig)
    except BincodeError as exc:
      debug "IBD GetTip serialize failed", peer, exc = exc.msg
      return Opt.none(GetTipResponse)
  debug "IBD GetTip serialize ok", peer, requestBytes = wireReq.len
  debug "IBD GetTip dialing",
    peer,
    protocol = syncer.chainSyncProtocol,
    peerConnected = syncer.sw.isConnected(peer)
  let conn =
    try:
      await syncer.sw.dial(peer, syncer.chainSyncProtocol)
    except DialFailedError as exc:
      debug "IBD GetTip dial failed", peer, exc = exc.msg, peerConnected = syncer.sw.isConnected(peer)
      return Opt.none(GetTipResponse)
  defer:
    await noCancel conn.reset()
  debug "IBD GetTip dial ok", peer, protocol = conn.protocol
  try:
    await writeCryptarchiaPrefixedInner(conn, wireReq)
  except BincodeError, LPStreamError:
    debug "IBD GetTip exchange failed", peer, exc = getCurrentExceptionMsg()
    return Opt.none(GetTipResponse)
  debug "IBD GetTip write ok", peer, requestBytes = wireReq.len
  let p = (await readCryptarchiaPrefixedInner(conn)).valueOr:
    debug "IBD GetTip response read failed", peer
    return Opt.none(GetTipResponse)
  debug "IBD GetTip read ok", peer, responseBytes = p.len
  let resp =
    try:
      decode(p, GetTipResponse, cryptarchiaSyncBincodeConfig)
    except BincodeError as exc:
      debug "IBD GetTip deserialize failed", peer, exc = exc.msg
      return Opt.none(GetTipResponse)
  case resp.kind
  of gtrTip:
    debug "IBD GetTip deserialize ok",
      peer,
      tip = sbyteutils.toHex(resp.tip.id),
      height = resp.tip.height
  of gtrFailure:
    debug "IBD GetTip deserialize ok (peer failure)",
      peer,
      reason = resp.failureMessage
  debug "IBD GetTip exchange complete", peer
  Opt.some(resp)

proc sendGetTipRequest*(
    syncer: Syncer,
    peer: PeerId,
    timeout: Duration,
): Future[Opt[GetTipResponse]] {.async: (raises: [CancelledError]).} =
  if timeout <= ZeroDuration:
    debug "IBD GetTip timed out", peer, timeout
    return Opt.none(GetTipResponse)
  let fut = requestTip(syncer, peer)
  if not await fut.withTimeout(timeout):
    debug "IBD GetTip timed out", peer, timeout
    return Opt.none(GetTipResponse)
  await fut

func decodeSyncBlock*(wire: openArray[byte]): Result[Block, string] =
  # Decodes a sync-wire block; `UncleHeaders` and `BlockTxs` bound both lists.
  try:
    ok(decode(wire, Block, cryptarchiaSyncBincodeConfig))
  except BincodeError as exc:
    err(exc.msg)

proc buildFramedDownloadReq(
    consensus: ConsensusState,
    targetBlock: BlockId,
    latestDownloadedId: Opt[BlockId],
): Opt[seq[byte]] =
  var knownBlocks = KnownBlocks(
    localTip: consensus.canonicalTip.id,
    latestImmutableBlock: consensus.latestImmutable.id,
  )
  for id in latestDownloadedId:
    knownBlocks.additionalBlocks.add(id)
  debug "Sync download blocks request",
    targetBlock = sbyteutils.toHex(targetBlock),
    localTip = sbyteutils.toHex(knownBlocks.localTip),
    latestImmutable = sbyteutils.toHex(knownBlocks.latestImmutableBlock),
    additionalKnown = knownBlocks.additionalBlocks.len
  try:
    let framedReq = addPrefixLengthToPayload(encode(
      RequestMessage(
        kind: rmDownloadBlocksRequest,
        downloadBlocksRequest: DownloadBlocksRequest(
          targetBlock: targetBlock,
          knownBlocks: knownBlocks,
        ),
      ),
      cryptarchiaSyncBincodeConfig,
    ))
    debug "Sync download serialize ok", framedBytes = framedReq.len
    Opt.some(framedReq)
  except BincodeError as exc:
    debug "Sync download serialize failed", exc = exc.msg
    Opt.none(seq[byte])

proc openDownloadStream(
    syncer: Syncer,
    peer: PeerId,
    framedReq: seq[byte],
    timeout: Duration,
): Future[Opt[Connection]] {.async: (raises: [CancelledError]).} =
  if timeout <= ZeroDuration:
    debug "Sync download timed out", peer, timeout
    return Opt.none(Connection)
  let addrs = syncer.sw.peerStore[AddressBook][peer]
  debug "Sync download dialing",
    peer,
    protocol = syncer.chainSyncProtocol,
    peerConnected = syncer.sw.isConnected(peer)
  let conn =
    try:
      # Omit forceDial so ConnManager enforces maxPeers and dial backoff;
      # discovered peers won't be dialed if the pool is already full at maxPeers.
      let dialFut = syncer.sw.dial(peer, addrs, @[syncer.chainSyncProtocol])
      if not await dialFut.withTimeout(timeout):
        debug "Sync download dial timed out", peer, timeout
        await cancelAndWait(dialFut)
        return Opt.none(Connection)
      await dialFut
    except DialFailedError as exc:
      debug "Sync download dial failed", peer, exc = exc.msg, peerConnected = syncer.sw.isConnected(peer)
      return Opt.none(Connection)
  debug "Sync download dial ok", peer, protocol = conn.protocol
  var ready = false
  defer:
    if not ready:
      await noCancel conn.reset()
  try:
    let writeFut = writeCryptarchiaFramed(conn, framedReq)
    if not await writeFut.withTimeout(timeout):
      debug "Sync download write timed out", peer, timeout
      return Opt.none(Connection)
    await writeFut
    await conn.closeWrite()
    debug "Sync download write ok", peer, framedBytes = framedReq.len
    ready = true
    Opt.some(conn)
  except LPStreamError as exc:
    debug "Sync download exchange failed", peer, exc = exc.msg
    Opt.none(Connection)

type
  DownloadFrameError {.pure.} = enum
    Interrupted
    RemoteFailure
    DecodeError

proc readDownloadFrame(
    conn: Connection,
    peer: PeerId,
    blocksRead: int,
    timeout: Duration,
): Future[Result[Opt[Block], DownloadFrameError]] {.async: (raises: [CancelledError]).} =
  let readFut = readCryptarchiaPrefixedInner(conn)
  if not await readFut.withTimeout(timeout):
    debug "Sync: download stream read timed out", peer, blocksRead, timeout
    return err(DownloadFrameError.Interrupted)
  let
    inner = (await readFut).valueOr:
      debug "Sync: download stream read failed", peer, blocksRead
      return err(DownloadFrameError.Interrupted)
    msg =
      try:
        decode(inner, DownloadBlocksResponse, cryptarchiaSyncBincodeConfig)
      except BincodeError as exc:
        debug "Sync: download frame decode failed", peer, exc = exc.msg
        return err(DownloadFrameError.DecodeError)
  case msg.kind
  of dbrFailure:
    debug "Sync: download stream failed", peer, reason = msg.blocksUnavailableReason
    err(DownloadFrameError.RemoteFailure)
  of dbrNoMoreBlocks:
    debug "Sync: download stream no more blocks", peer, blocksRead
    ok(Opt.none(Block))
  of dbrBlock:
    let blk = decodeSyncBlock(msg.downloadedBlock).valueOr:
      debug "Sync: block decode failed", peer, reason = error
      return err(DownloadFrameError.DecodeError)
    ok(Opt.some(blk))

type
  ProbeAction {.pure.} = enum
    Skip
    Accept
    Reject

  ProbedDownloadStream = object
    peer: PeerId
    conn: Connection
    firstBlock: Block

  OpenedDownloadStream = object
    peer: PeerId
    conn: Connection
    firstBlockId: BlockId

func supportsProtocol(protoBook: ProtoBook, peerId: PeerId, proto: string): bool =
  protoBook.book.withValue(peerId, protos):
    return proto in protos[]
  false

proc select_peers*(syncer: Syncer): seq[PeerId] =
  let
    protoBook = syncer.sw.peerStore[ProtoBook]
    proto = syncer.chainSyncProtocol
    # TODO: Remove protocol filter on connected peers once handshake protocol filtering lands.
    connEligible = syncer.peerProvider().filterIt(
      supportsProtocol(protoBook, it, proto))
    connSet = connEligible.toHashSet
    # Skip ProtoBook filtering for discovered peers: they haven't run Identify
    # yet, and any existing entry from a prior connection may be stale.
    discEligible = syncer.discoveredPeerProvider().filterIt(it notin connSet)
  var peers = syncer.sw.rng.pick(connEligible, MaxConnectedPeersPerDownload).valueOr(@[])
  peers.add(syncer.sw.rng.pick(discEligible, MaxDiscoveredPeersPerDownload).valueOr(@[]))
  peers

func classifyProbedBlock(
    syncer: Syncer,
    blk: Block,
    prevId: BlockId,
    blocksRead: int,
): (ProbeAction, BlockId) =
  if blocksRead > 0 and blk.header.parentBlock != prevId:
    return (ProbeAction.Reject, default(BlockId))
  let
    id = blockId(blk.header)
    h = syncer.consensus.blockHeight(id).valueOr:
      let action =
        if syncer.processor.ledger.hasState(blk.header.parentBlock): ProbeAction.Accept
        else: ProbeAction.Reject
      return (action, id)
  if h <= syncer.consensus.latestImmutable.height:
    return (ProbeAction.Reject, id)
  if blocksRead + 1 == MaxRequestBlocks:
    return (ProbeAction.Accept, id)
  (ProbeAction.Skip, id)

proc probeDownloadPeer(
    syncer: Syncer,
    peer: PeerId,
    framedReq: seq[byte],
    streamTimeout: Duration,
): Future[Opt[ProbedDownloadStream]] {.async: (raises: [CancelledError]).} =
  let conn = (await openDownloadStream(syncer, peer, framedReq, streamTimeout)).valueOr:
    return Opt.none(ProbedDownloadStream)
  var
    keepOpen = false
    blocksRead = 0
    prevId: BlockId
  defer:
    if not keepOpen:
      await noCancel conn.reset()
  while true:
    let
      blkOpt = (await readDownloadFrame(conn, peer, blocksRead, streamTimeout)).valueOr:
        return Opt.none(ProbedDownloadStream)
      blk = blkOpt.valueOr:
        debug "Sync download first frame had no blocks", peer, blocksRead
        return Opt.none(ProbedDownloadStream)
      (action, id) = classifyProbedBlock(syncer, blk, prevId, blocksRead)
    case action
    of ProbeAction.Reject:
      debug "Sync download probe rejected frame", peer, blocksRead
      return Opt.none(ProbedDownloadStream)
    of ProbeAction.Skip:
      prevId = id
      inc blocksRead
    of ProbeAction.Accept:
      keepOpen = true
      return Opt.some(ProbedDownloadStream(peer: peer, conn: conn, firstBlock: blk))

proc logIngestedBlock(peer: PeerId, blk: Block, id: BlockId) =
  template hdr: untyped = blk.header
  var leaderKeyBytes: array[EdPublicKeySize, byte]
  doAssert toBytes(hdr.proofOfLeadership.leaderKey, leaderKeyBytes) == EdPublicKeySize
  info "Sync ingested block",
    peer,
    id = sbyteutils.toHex(id),
    bedrockVersion = hdr.bedrockVersion,
    parent = sbyteutils.toHex(hdr.parentBlock),
    slot = hdr.slot,
    bodyRoot = sbyteutils.toHex(hdr.bodyRoot),
    txCount = blk.txs.len,
    polLeaderVoucher = sbyteutils.toHex(hdr.proofOfLeadership.leaderVoucher),
    polEntropyContribution = sbyteutils.toHex(hdr.proofOfLeadership.entropyContribution),
    polProof = sbyteutils.toHex(hdr.proofOfLeadership.proof),
    polLeaderKey = sbyteutils.toHex(leaderKeyBytes),
    blockSignature = sbyteutils.toHex(blk.signature.data)

type
  IngestKind {.pure.} = enum
    Stop
    InFlight
    Applied

  IngestResult = object
    case kind: IngestKind
    of IngestKind.Applied:
      height: uint64
    of IngestKind.Stop, IngestKind.InFlight:
      discard

proc ingestDownloadedBlock(
    syncer: Syncer,
    peer: PeerId,
    blk: Block,
    id: BlockId,
    cursorHeight: uint64,
): Future[IngestResult] {.async: (raises: [CancelledError]).} =
  (await syncer.processor.addBlock(blk, id)).isOkOr:
    # Sync streams blocks in parent order, so even a recoverable error
    # means this peer's stream is unusable (unless already applied or in flight).
    case error.kind
    of BlockApplyErrorKind.AlreadyApplied:
      debug "Sync: block already applied", peer, blockId = sbyteutils.toHex(id)
      let h = syncer.consensus.blockHeight(id).valueOr(0)
      if h > cursorHeight:
        return IngestResult(kind: IngestKind.Applied, height: h)
      return IngestResult(kind: IngestKind.Stop)
    of BlockApplyErrorKind.InFlight:
      debug "Sync: block already in flight", peer, blockId = sbyteutils.toHex(id)
      return IngestResult(kind: IngestKind.InFlight)
    elif error.kind.isRecoverable:
      debug "Sync: block deferred, cancelling download",
        peer, blockId = sbyteutils.toHex(id), err = error.kind
      return IngestResult(kind: IngestKind.Stop)
    else:
      warn "Sync: invalid block from peer, cancelling download",
        peer, blockId = sbyteutils.toHex(id), err = $error
      return IngestResult(kind: IngestKind.Stop)
  logIngestedBlock(peer, blk, id)
  IngestResult(
    kind: IngestKind.Applied,
    height: max(cursorHeight, syncer.consensus.blockHeight(id).valueOr(0)),
  )

# Spec: [Cryptarchia Bootstrapping & Synchronization § Selecting Peers for Downloading]
# https://github.com/logos-co/logos-lips/blob/663ae35d59d834784dd086cc5f14ec35e8dbecf5/docs/blockchain/raw/cryptarchia-v1-bootstr-sync.md#L343-L362
# Send the request to all selected peers concurrently and use the response of
# the first peer whose first item validates, dropping all other responses.
proc send_request_to_peers(
    syncer: Syncer,
    peers: seq[PeerId],
    framedReq: seq[byte],
    cursorHeight: uint64,
    streamTimeout: Duration,
): Future[Opt[OpenedDownloadStream]] {.async: (raises: [CancelledError]).} =
  var pending = peers.mapIt(probeDownloadPeer(syncer, it, framedReq, streamTimeout))
  defer:
    await cancelAndWait(pending)
    for fut in pending:
      if fut.completed():
        fut.value().withValue(loser):
          await noCancel loser.conn.reset()
  while pending.len > 0:
    let done = await race(pending[0], pending.toOpenArray(1, pending.high))
    pending.keepItIf(it != done)
    let cand = (await done).valueOr:
      continue
    var accepted = false
    try:
      let id = blockId(cand.firstBlock.header)
      if (await ingestDownloadedBlock(syncer, cand.peer, cand.firstBlock, id, cursorHeight)).kind ==
          IngestKind.Stop:
        continue
      accepted = true
      return Opt.some(OpenedDownloadStream(peer: cand.peer, conn: cand.conn, firstBlockId: id))
    finally:
      if not accepted:
        await noCancel cand.conn.reset()
  Opt.none(OpenedDownloadStream)

proc consumeDownloadBatch(
    syncer: Syncer,
    win: OpenedDownloadStream,
    targetBlock: BlockId,
    startHeight: uint64,
    streamTimeout: Duration,
): Future[Result[(BlockId, uint64), void]] {.async: (raises: [CancelledError]).} =
  let peer = win.peer
  var
    id = win.firstBlockId
    ingest =
      block:
        let h = syncer.consensus.blockHeight(id)
        if h.isSome: IngestResult(kind: IngestKind.Applied, height: h.get())
        else: IngestResult(kind: IngestKind.InFlight)
    progressed = false
    blocksRead = 1
    cursorHeight = startHeight
    prevId = id
    lastId: BlockId
  defer:
    await noCancel win.conn.reset()

  while true:
    case ingest.kind
    of IngestKind.Stop:
      return err()
    of IngestKind.InFlight:
      discard
    of IngestKind.Applied:
      progressed = true
      lastId = id
      cursorHeight = max(cursorHeight, ingest.height)
      if id == targetBlock:
        debug "Sync: target reached", peer, targetBlock = sbyteutils.toHex(targetBlock)
        return ok((id, cursorHeight))
    let
      blkOpt = (await readDownloadFrame(win.conn, peer, blocksRead, streamTimeout)).valueOr:
        if error == DownloadFrameError.DecodeError or not progressed:
          return err()
        debug "Sync: stream interrupted after partial progress, continuing",
          peer, blocksApplied = blocksRead, reason = error
        return ok((lastId, cursorHeight))
      blk = blkOpt.valueOr:
        if not progressed:
          debug "Sync: batch made no progress", peer, blocksRead
          return err()
        info "Sync: batch applied, continuing", peer, blocksApplied = blocksRead
        return ok((lastId, cursorHeight))
    if blk.header.parentBlock != prevId:
      debug "Sync: non-contiguous block stream",
        peer,
        parent = sbyteutils.toHex(blk.header.parentBlock),
        expectedParent = sbyteutils.toHex(prevId)
      return err()
    id = blockId(blk.header)
    prevId = id
    inc blocksRead
    ingest = await ingestDownloadedBlock(syncer, peer, blk, id, cursorHeight)

proc download_blocks*(
    syncer: Syncer,
    targetBlock: BlockId,
    streamTimeout: Duration = DownloadStreamTimeout,
): Future[bool] {.async: (raises: [CancelledError]).} =
  var
    latestDownloadedId = Opt.none(BlockId)
    cursorHeight = syncer.consensus.latestImmutable.height
  debug "Sync download loop start", targetBlock = sbyteutils.toHex(targetBlock)

  while true:
    if syncer.consensus.hasBlock(targetBlock):
      debug "Sync: target already local", targetBlock = sbyteutils.toHex(targetBlock)
      return true

    let
      peers = select_peers(syncer)
      framedReq = buildFramedDownloadReq(syncer.consensus, targetBlock, latestDownloadedId).valueOr:
        return false
      win = (await send_request_to_peers(syncer, peers, framedReq, cursorHeight, streamTimeout)).valueOr:
        debug "Sync: download request failed", targetBlock = sbyteutils.toHex(targetBlock)
        return syncer.consensus.hasBlock(targetBlock)
      (lastId, nextHeight) =
        (await consumeDownloadBatch(syncer, win, targetBlock, cursorHeight, streamTimeout)).valueOr:
          return syncer.consensus.hasBlock(targetBlock)
    if lastId == targetBlock:
      return true
    latestDownloadedId = Opt.some(lastId)
    cursorHeight = nextHeight

proc queryTrustedTipsOnce(
    syncer: Syncer,
    bootstrapPeerProvider: PeerProvider,
    tipTimeout: Duration,
): Future[seq[BlockId]] {.async: (raises: [CancelledError]).} =
  let peers = bootstrapPeerProvider()
  if peers.len == 0:
    return @[]
  let futs = peers.mapIt(sendGetTipRequest(syncer, it, tipTimeout))
  try:
    await allFutures(futs)
  except CancelledError as exc:
    await cancelAndWait(futs)
    raise exc

  var tips: seq[BlockId]
  for i, fut in futs:
    let
      peer = peers[i]
      resp = (await fut).valueOr:
        debug "IBD: GetTip failed", peer
        continue
    case resp.kind
    of gtrFailure:
      debug "IBD: GetTip returned failure", peer, reason = resp.failureMessage
    of gtrTip:
      let tip = resp.tip.id
      info "IBD: GetTip returned success",
        peer,
        targetBlock = sbyteutils.toHex(tip),
        height = resp.tip.height,
        slot = resp.tip.slot
      if tip notin tips:
        tips.add(tip)
  tips

proc queryTrustedTips(
    syncer: Syncer,
    bootstrapPeerProvider: PeerProvider,
    roundDelay: Duration,
    tipTimeout: Duration,
): Future[seq[BlockId]] {.async: (raises: [CancelledError]).} =
  for attempt in 0 .. MaxTipRetries:
    let tips = await queryTrustedTipsOnce(syncer, bootstrapPeerProvider, tipTimeout)
    if tips.len > 0 or attempt == MaxTipRetries:
      return tips
    let delay = roundDelay * (1 shl attempt)
    warn "IBD: no trusted peer provided a valid tip, retrying",
      retry = attempt + 1, maxRetries = MaxTipRetries, delay
    await sleepAsync(delay)

proc initialBlockDownload*(
    syncer: Syncer,
    bootstrapPeerProvider: PeerProvider,
    roundDelay: Duration = IbdRoundDelay,
    tipTimeout: Duration = GetTipTimeout,
    streamTimeout: Duration = DownloadStreamTimeout,
): Future[void] {.async: (raises: [IBDFailure, CancelledError]).} =
  if bootstrapPeerProvider == nil:
    debug "IBD skipped: no configured peers"
    return
  if syncer.peerProvider == nil or syncer.discoveredPeerProvider == nil:
    warn "IBD failed: download peer providers not configured"
    raise newException(IBDFailure, "Initial block download failed: download peer providers not configured")

  info "Starting initial block download", protocol = syncer.chainSyncProtocol

  while true:
    let tips = await queryTrustedTips(syncer, bootstrapPeerProvider, roundDelay, tipTimeout)
    if tips.len == 0:
      warn "IBD failed: no trusted peer provided a valid tip"
      raise newException(IBDFailure, "Initial block download failed: no trusted peer provided a valid tip")

    let unsyncedTips = tips.filterIt(not syncer.consensus.hasBlock(it))
    if unsyncedTips.len == 0:
      return

    for tip in unsyncedTips:
      if await download_blocks(syncer, tip, streamTimeout):
        info "IBD synced target tip", targetBlock = sbyteutils.toHex(tip)
      else:
        debug "IBD: target tip sync incomplete", targetBlock = sbyteutils.toHex(tip)

    await sleepAsync(roundDelay)

{.pop.}
