# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://opensource.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to these terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/sequtils,
  chronos/unittest2/asynctests,
  libp2p/switch,
  ../../../logos_chain/networking/network,
  ../../../logos_chain/core/types,
  ../../../logos_chain/sync/[framing, types, sync_client, sync_server, syncer],
  ./helpers,
  ../../testutil

template peerProvider(peers: varargs[PeerId]): PeerProvider =
  (proc(): seq[PeerId] = @peers)

proc mountStalledServer(
    sw: Switch, gate: Future[void].Raising([CancelledError])
) {.raises: [LPError].} =
  let lp = LPProtocol.new(
    codecs = @[testChainSyncProtocol],
    handler = proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
      await gate
  )
  lp.started = true
  sw.mount(lp)

proc framedBlockResp(blk: ValidBlock): seq[byte] =
  try:
    addPrefixLengthToPayload(encode(
      DownloadBlocksResponse(
        kind: dbrBlock,
        downloadedBlock: encode(blk, cryptarchiaSyncBincodeConfig),
      ),
      cryptarchiaSyncBincodeConfig,
    ))
  except BincodeError as exc:
    raiseAssert exc.msg

proc awaitRemoteReset(
    conn: Connection, resetEvent: AsyncEvent
) {.async: (raises: [CancelledError]).} =
  let pad = newSeq[byte](64 * 1024)
  try:
    while true:
      await conn.write(pad)
  except LPStreamResetError:
    resetEvent.fire()
  except LPStreamError:
    discard

proc mountStaticBatchServer(
    sw: Switch,
    blks: openArray[ValidBlock],
    onStream: proc() {.gcsafe, raises: [].} = nil,
    onReset: AsyncEvent = nil,
    waitFor: AsyncEvent = nil,
) {.raises: [LPError].} =
  var frames = newSeqOfCap[seq[byte]](blks.len + 1)
  try:
    for blk in blks:
      frames.add(framedBlockResp(blk))
    frames.add(addPrefixLengthToPayload(encode(
      DownloadBlocksResponse(kind: dbrNoMoreBlocks),
      cryptarchiaSyncBincodeConfig,
    )))
  except BincodeError as exc:
    raiseAssert exc.msg
  let lp = LPProtocol.new(
    codecs = @[testChainSyncProtocol],
    handler = proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
      defer:
        await noCancel conn.close()
      if onStream != nil:
        onStream()
      discard await readCryptarchiaPrefixedInner(conn, MaxSyncRequestWireSize)
      if waitFor != nil:
        doAssert await waitFor.wait().withTimeout(2.seconds)
      try:
        for frame in frames:
          await writeCryptarchiaFramed(conn, frame)
      except LPStreamResetError:
        if onReset != nil:
          onReset.fire()
        return
      except LPStreamError:
        return
      if onReset != nil:
        await awaitRemoteReset(conn, onReset)
  )
  lp.started = true
  sw.mount(lp)

suite "sync/initial_block_download (download blocks)":
  test "decodeSyncBlock roundtrip (genesis block on sync wire)":
    let
      genesis = testGenesisBlock()
      genesisWire = try:
        encode(genesis, cryptarchiaSyncBincodeConfig)
      except BincodeError:
        fail getCurrentExceptionMsg()
      blk = decodeSyncBlock(genesisWire).get
    check blockId(blk.header) == blockId(genesis.header)

  test "decodeSyncBlock bounds the uncle count":
    let
      genesis = testGenesisBlock()
      uncle = SignedHeader(header: genesis.header, signature: DefaultEd25519Signature)
    template wire(uncles: seq[SignedHeader]): seq[byte] =
      encode(
        Block(header: genesis.header, signature: genesis.signature,
              uncleHeaders: UncleHeaders(uncles), txs: BlockTxs(@[])),
        cryptarchiaSyncBincodeConfig)
    check:
      decodeSyncBlock(wire(@[uncle, uncle, uncle, uncle])).isOk
      decodeSyncBlock(wire(@[uncle, uncle, uncle, uncle, uncle])).isErr

  test "cappedDownloadPathBlockIds returns target block when path is one hop":
    let
      sm = minimalValidSignedTx()
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      cs = ConsensusState.init(genesis.header, securityParam = 1, densitySlotWindow = 100, forkChoiceRule = ForkChoiceRule.Bootstrap)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [sm])
      b1id = blockId(b1.header)
    check cs.addHeaderAndTryUpdateTip(b1.header, b1id)
    let
      req = DownloadBlocksRequest(
        targetBlock: b1id,
        knownBlocks: KnownBlocks(
          localTip: gid,
          latestImmutableBlock: gid,
        ),
      )
      sendIds = cappedDownloadPathBlockIds(cs, req)
    check:
      sendIds.len == 1
      sendIds[0] == b1id

  test "cappedDownloadPathBlockIds caps batch at MaxRequestBlocks":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      serverChain = initTestChain(genesis, securityParam = 1)
      tipId = extendChainAfterGenesis(serverChain, MaxRequestBlocks + 5)
      req = DownloadBlocksRequest(
        targetBlock: tipId,
        knownBlocks: KnownBlocks(
          localTip: gid,
          latestImmutableBlock: gid,
        ),
      )
      sendIds = cappedDownloadPathBlockIds(serverChain.consensus, req)
    check:
      sendIds.len == MaxRequestBlocks
      sendIds[0] != tipId

  asyncTest "download_blocks paginates over MaxRequestBlocks carrying latestDownloadedId across peers":
    const k = uint64(MaxRequestBlocks + 10)
    let
      genesis = testGenesisBlock()
      serverChain = initTestChain(genesis, securityParam = k)
      clientChain = initTestChain(genesis, securityParam = k)
      # Keep client's localTip on a taller fork across batch 1 so batch 2 relies on additionalBlocks.
      clientForkTip = extendChainAfterGenesis(clientChain, MaxRequestBlocks + 2)
      targetTip = extendChainAfterGenesis(serverChain, MaxRequestBlocks + 5, startSlot = 2)
    check:
      clientChain.consensus.canonicalTip.id == clientForkTip
      not clientChain.consensus.hasBlock(targetTip)
    var batch = 0
    withSwitches:
      let
        (peer1, peer2, client) = (startSwitch(), startSwitch(), startSwitch())
        dynamicPeers: PeerProvider = proc(): seq[PeerId] =
          inc batch
          if batch == 1: @[peer1.peerInfo.peerId]
          else: @[peer2.peerInfo.peerId]
      mountTestServer(peer1, serverChain)
      mountTestServer(peer2, serverChain)
      withClientSyncerOn(client, clientChain, dynamicPeers):
        await client.connect(peer1.peerInfo.peerId, peer1.peerInfo.addrs, forceDial = true)
        await client.connect(peer2.peerInfo.peerId, peer2.peerInfo.addrs, forceDial = true)
        check:
          await download_blocks(clientSyncer, targetTip)
          batch == 2
          clientChain.consensus.canonicalTip.id == targetTip

  asyncTest "download_blocks returns false when target block is unknown on server":
    let genesis = testGenesisBlock()
    withSyncPair(initTestChain(genesis), initTestChain(genesis)):
      check not (await download_blocks(clientSyncer, exampleBlockId(0x99)))

  asyncTest "download_blocks aborts without looping when peer repeats already-applied blocks":
    let
      genesis = testGenesisBlock()
      clientChain = initTestChain(genesis, securityParam = uint64(MaxRequestBlocks + 10))
    var
      blks = newSeqOfCap[ValidBlock](MaxRequestBlocks)
      parentHdr = genesis.header
      parentId = blockId(parentHdr)
      streams = 0
    for slot in 1 .. MaxRequestBlocks:
      let blk = childValidBlock(parentHdr, parentId, SlotNumber(slot.uint64), [])
      check seedValidBlock(clientChain, blk)
      blks.add(blk)
      parentHdr = blk.header
      parentId = blockId(blk.header)
    withSwitches:
      let (server, client) = (startSwitch(), startSwitch())
      mountStaticBatchServer(
        server, blks, proc() {.gcsafe, raises: [].} = inc streams)
      withClientSyncerOn(client, clientChain, peerProvider(server.peerInfo.peerId)):
        await client.connect(server.peerInfo.peerId, server.peerInfo.addrs, forceDial = true)
        check:
          # Canonical repeat (ending at canonicalTip) stops in 1 round without cursor bump.
          not (await download_blocks(clientSyncer, exampleBlockId(0x99)))
          streams == 1
        discard extendChainAfterGenesis(clientChain, MaxRequestBlocks + 1, startSlot = 2)
        streams = 0
        check:
          # Non-canonical repeat advances once, sees h <= cursorHeight on round 2, and stops.
          not (await download_blocks(clientSyncer, exampleBlockId(0x99)))
          streams == 2

  asyncTest "download_blocks aborts on non-contiguous, unanchored, or invalid block stream":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      a1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      a1id = blockId(a1.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(2), [])
      b1id = blockId(b1.header)
      b2 = childValidBlock(b1.header, b1id, SlotNumber(3), [])
      b2id = blockId(b2.header)
      c1 = childValidBlock(genesis.header, gid, SlotNumber(3), [])
      c1id = blockId(c1.header)
      c2Bad = mkChildValidBlock(c1.header, c1id, SlotNumber(4))
      c2BadId = blockId(c2Bad.header)
      clientChain = initTestChain(genesis)
    var badStreams = 0
    withSwitches:
      let (nonContigPeer, unanchoredPeer, invalidPeer, client) =
        (startSwitch(), startSwitch(), startSwitch(), startSwitch())
      mountStaticBatchServer(nonContigPeer, [a1, b1])
      mountStaticBatchServer(unanchoredPeer, [b2])
      mountStaticBatchServer(
        invalidPeer, [c1, c2Bad], proc() {.gcsafe, raises: [].} = inc badStreams)
      withClientSyncerOn(client, clientChain, peerProvider(nonContigPeer.peerInfo.peerId)):
        for peer in [nonContigPeer, unanchoredPeer, invalidPeer]:
          await client.connect(peer.peerInfo.peerId, peer.peerInfo.addrs, forceDial = true)
        check:
          # Non-contiguous parent link (b1.parent != a1id).
          not (await download_blocks(clientSyncer, b1id))
          clientChain.consensus.hasBlock(a1id)
          not clientChain.consensus.hasBlock(b1id)
        clientSyncer.peerProvider = peerProvider(unanchoredPeer.peerInfo.peerId)
        check:
          # First frame missing parent (OrphanBuffered -> isRecoverable abort).
          not (await download_blocks(clientSyncer, b2id))
          not clientChain.consensus.hasBlock(b2id)
        clientSyncer.peerProvider = peerProvider(invalidPeer.peerInfo.peerId)
        check:
          # Invalid block after valid prefix aborts immediately without batch-2 retry.
          not (await download_blocks(clientSyncer, c2BadId))
          badStreams == 1
          clientChain.consensus.hasBlock(c1id)
          not clientChain.consensus.hasBlock(c2BadId)

  asyncTest "sync handler closes the stream when additionalBlocks exceeds MaxKnownAdditionalBlocks":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      serverChain = initTestChain(genesis)
      clientChain = initTestChain(genesis)
    check seedValidBlock(serverChain, b1)
    proc queryFirstFrame(
        sw: Switch, peer: PeerId, extraCount: int
    ): Future[Opt[DownloadBlocksResponseKind]] {.async.} =
      let
        req = RequestMessage(
          kind: rmDownloadBlocksRequest,
          downloadBlocksRequest: DownloadBlocksRequest(
            targetBlock: b1id,
            knownBlocks: KnownBlocks(
              localTip: gid,
              latestImmutableBlock: gid,
              additionalBlocks: newSeq[BlockId](extraCount),
            ),
          ),
        )
        conn = await sw.dial(peer, testChainSyncProtocol)
      defer:
        await noCancel conn.close()
      # The server can close after the prefix, before the payload write.
      try:
        await writeCryptarchiaPrefixedInner(conn, encode(req, cryptarchiaSyncBincodeConfig))
      except LPStreamError:
        return Opt.none(DownloadBlocksResponseKind)
      let inner = (await readCryptarchiaPrefixedInner(conn, MaxSyncResponseWireSize)).valueOr:
        return Opt.none(DownloadBlocksResponseKind)
      Opt.some(decode(inner, DownloadBlocksResponse, cryptarchiaSyncBincodeConfig).kind)
    withSyncPair(serverChain, clientChain):
      check:
        (await queryFirstFrame(client, server.peerInfo.peerId, MaxKnownAdditionalBlocks)) ==
          Opt.some(dbrBlock)
        (await queryFirstFrame(client, server.peerInfo.peerId, MaxKnownAdditionalBlocks + 1)).isNone

  asyncTest "sync handler closes a stream that sends no request":
    const requestReadTimeout = 100.milliseconds
    withSwitches:
      let
        server = startSwitch()
        client = startSwitch()
      mountTestServer(
        server, initTestChain(testGenesisBlock()),
        requestReadTimeout = requestReadTimeout)
      let conn = await client.dial(
        server.peerInfo.peerId, server.peerInfo.addrs, testChainSyncProtocol)
      try:
        let readFut = readCryptarchiaPrefixedInner(conn, MaxSyncResponseWireSize)
        check:
          await readFut.withTimeout(requestReadTimeout + 2.seconds)
          (await readFut).isNone
      finally:
        await noCancel conn.close()

  asyncTest "select_peers caps and filters ineligible peers":
    let
      unsupported = getRandomPeerId()
      noProto = getRandomPeerId()
      connIds = @[unsupported, noProto] &
        newSeqWith(MaxConnectedPeersPerDownload + 4, getRandomPeerId())
      discIds = newSeqWith(MaxDiscoveredPeersPerDownload + 4, getRandomPeerId())
    withSwitches:
      let sw = startSwitch()
      for pid in connIds:
        if pid notin [unsupported, noProto]:
          sw.peerStore[ProtoBook][pid] = @[testChainSyncProtocol]
      sw.peerStore[ProtoBook][unsupported] = @["/ipfs/id/1.0.0"]
      withClientSyncerWithDiscoveredOn(
        sw,
        initTestChain(testGenesisBlock()),
        proc(): seq[PeerId] = connIds,
        proc(): seq[PeerId] = discIds,
      ):
        let selected = select_peers(clientSyncer)
        check:
          selected.len == MaxConnectedPeersPerDownload + MaxDiscoveredPeersPerDownload
          unsupported notin selected
          noProto notin selected

  asyncTest "download_blocks handles discovered-only peers and fan-out edge cases":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      b2 = childValidBlock(b1.header, b1id, SlotNumber(2), [])
      b2id = blockId(b2.header)
      chain1 = initTestChain(genesis)
      chain2 = initTestChain(genesis)
      clientChain = initTestChain(genesis)
      deadPeer = getRandomPeerId()
      deadAddr = MultiAddress.init("/ip4/127.0.0.1/tcp/9").tryGet()
      stallGate = Future[void].Raising([CancelledError]).init("test.stallGate")
    defer:
      stallGate.cancelSoon()
    check:
      seedValidBlock(chain1, b1)
      seedValidBlock(chain2, b1)
      seedValidBlock(chain2, b2)

    withSwitches:
      let
        (stallingPeer, emptyPeer, peer1, peer2) =
          (startSwitch(), startSwitch(), startSwitch(), startSwitch())
        client = await startQuicTestSwitch(maxConnections = 4)
      defer:
        await client.stop()
      mountStalledServer(stallingPeer, stallGate)
      mountStaticBatchServer(emptyPeer, [])
      mountTestServer(peer1, chain1)
      mountTestServer(peer2, chain2)
      client.peerStore[AddressBook][deadPeer] = @[deadAddr]
      for peer in [peer1, peer2]:
        client.peerStore[AddressBook][peer.peerInfo.peerId] = peer.peerInfo.addrs

      withClientSyncerOn(client, clientChain, peerProvider()):
        # Zero eligible peers (connected and discovered both empty).
        check not (await download_blocks(clientSyncer, b1id))

        # Discovered peers only (no connected peers), racing two valid peers + a DialFailedError peer.
        clientSyncer.discoveredPeerProvider =
          peerProvider(deadPeer, peer1.peerInfo.peerId, peer2.peerInfo.peerId)
        check:
          await download_blocks(clientSyncer, b1id)
          clientChain.consensus.canonicalTip.id == b1id

        # Connected peers cannot serve b2 (stalling, frame-0 dbrNoMoreBlocks,
        # and dbrFailure), so download_blocks falls back to unconnected peer2.
        await client.disconnect(peer2.peerInfo.peerId)
        for peer in [stallingPeer, emptyPeer, peer1]:
          await client.connect(peer.peerInfo.peerId, peer.peerInfo.addrs, forceDial = true)
        clientSyncer.peerProvider = peerProvider(
          stallingPeer.peerInfo.peerId,
          emptyPeer.peerInfo.peerId,
          peer1.peerInfo.peerId,
        )
        clientSyncer.discoveredPeerProvider = peerProvider(peer2.peerInfo.peerId)
        check:
          not client.isConnected(peer2.peerInfo.peerId)
          await download_blocks(clientSyncer, b2id)
          client.isConnected(peer2.peerInfo.peerId)
          clientChain.consensus.canonicalTip.id == b2id

        # All available peers stall past streamTimeout.
        clientSyncer.peerProvider = peerProvider(stallingPeer.peerInfo.peerId)
        clientSyncer.discoveredPeerProvider = peerProvider()
        check not (await download_blocks(
          clientSyncer, exampleBlockId(0x77), streamTimeout = 20.milliseconds))

  asyncTest "download_blocks aborts malformed stream and resets connection":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      # Target beyond b1 so downloadBlocks reads past b1Frame into badFrame.
      targetAfterB1 = exampleBlockId(0x99)
      clientChain = initTestChain(genesis)
      streamReset = newAsyncEvent()
      b1Frame = framedBlockResp(b1)
      badFrame = addPrefixLengthToPayload(@[0xFF'u8])
    var batches = 0
    let
      streamProto = LPProtocol.new(
        codecs = @[testChainSyncProtocol],
        handler = proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
          defer:
            await noCancel conn.close()
          if (await readCryptarchiaPrefixedInner(conn, MaxSyncRequestWireSize)).isNone:
            return
          inc batches
          try:
            await writeCryptarchiaFramed(conn, b1Frame)
            await writeCryptarchiaFramed(conn, badFrame)
          except LPStreamResetError:
            streamReset.fire()
            return
          except LPStreamError:
            return
          await awaitRemoteReset(conn, streamReset)
      )
    streamProto.started = true
    withSwitches:
      let (server, client) = (startSwitch(), startSwitch())
      server.mount(streamProto)
      withClientSyncerOn(client, clientChain, peerProvider(server.peerInfo.peerId)):
        await client.connect(server.peerInfo.peerId, server.peerInfo.addrs, forceDial = true)
        check:
          not (await download_blocks(clientSyncer, targetAfterB1))
          batches == 1
          clientChain.consensus.hasBlock(b1id)
          await streamReset.wait().withTimeout(1.seconds)

  asyncTest "download_blocks resumes from partial progress when stream drops mid-batch":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(2), [])
      b1id = blockId(b1.header)
      b2 = childValidBlock(b1.header, b1id, SlotNumber(3), [])
      b2id = blockId(b2.header)
      clientChain = initTestChain(genesis, securityParam = 5)
      # Keep client's localTip on a taller fork so batch 2 relies on additionalBlocks.
      clientForkTip = extendChainAfterGenesis(clientChain, 3)
      b1Frame = framedBlockResp(b1)
      b2Frame = framedBlockResp(b2)
    var
      batch = 0
      batch2Additional: seq[BlockId]
    let
      dropProto = LPProtocol.new(
        codecs = @[testChainSyncProtocol],
        handler = proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
          defer:
            await noCancel conn.close()
          if (await readCryptarchiaPrefixedInner(conn, MaxSyncRequestWireSize)).isNone:
            return
          try:
            await writeCryptarchiaFramed(conn, b1Frame)
          except LPStreamError:
            discard
      )
      resumeProto = LPProtocol.new(
        codecs = @[testChainSyncProtocol],
        handler = proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
          defer:
            await noCancel conn.close()
          let raw = (await readCryptarchiaPrefixedInner(conn, MaxSyncRequestWireSize)).valueOr:
            return
          try:
            batch2Additional =
              decode(raw, RequestMessage, cryptarchiaSyncBincodeConfig)
                .downloadBlocksRequest.knownBlocks.additionalBlocks
            await writeCryptarchiaFramed(conn, b2Frame)
          except BincodeError, LPStreamError:
            discard
      )
    dropProto.started = true
    resumeProto.started = true
    withSwitches:
      let
        (peer1, peer2, client) = (startSwitch(), startSwitch(), startSwitch())
        dynamicPeers: PeerProvider = proc(): seq[PeerId] =
          inc batch
          if batch == 1: @[peer1.peerInfo.peerId]
          else: @[peer2.peerInfo.peerId]
      peer1.mount(dropProto)
      peer2.mount(resumeProto)
      withClientSyncerOn(client, clientChain, dynamicPeers):
        await client.connect(peer1.peerInfo.peerId, peer1.peerInfo.addrs, forceDial = true)
        await client.connect(peer2.peerInfo.peerId, peer2.peerInfo.addrs, forceDial = true)
        check:
          await download_blocks(clientSyncer, b2id)
          batch == 2
          batch2Additional == @[b1id]
          clientChain.consensus.canonicalTip.id == clientForkTip
          clientChain.consensus.hasBlock(b2id)

  asyncTest "send_request_to_peers rejects fast invalid, unanchored, or stale peers without dropping honest stream":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1Blk = childBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      b2 = childValidBlock(b1.header, b1id, SlotNumber(2), [])
      b2id = blockId(b2.header)
      b3 = childValidBlock(b2.header, b2id, SlotNumber(3), [])
      badSigB2 = mkChildValidBlock(b1.header, b1id, SlotNumber(2))
      badSlotB2 = childValidBlock(b1.header, b1id, SlotNumber(1), [])
      b1Frame = framedBlockResp(b1)
      b2Frame = framedBlockResp(b2)
      clientChain = initTestChain(genesis)
      stallGate = Future[void].Raising([CancelledError]).init("test.griefStallGate")
      badSigRejected = newAsyncEvent()
      badSlotRejected = newAsyncEvent()
      unanchoredRejected = newAsyncEvent()
      belowLibRejected = newAsyncEvent()
      staleRejected = newAsyncEvent()
      honestProto = LPProtocol.new(
        codecs = @[testChainSyncProtocol],
        handler = proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
          defer:
            await noCancel conn.close()
          if (await readCryptarchiaPrefixedInner(conn, MaxSyncRequestWireSize)).isNone:
            return
          doAssert await badSigRejected.wait().withTimeout(2.seconds)
          doAssert await badSlotRejected.wait().withTimeout(2.seconds)
          doAssert await unanchoredRejected.wait().withTimeout(2.seconds)
          doAssert await belowLibRejected.wait().withTimeout(2.seconds)
          doAssert await staleRejected.wait().withTimeout(2.seconds)
          try:
            await writeCryptarchiaFramed(conn, b1Frame)
            await writeCryptarchiaFramed(conn, b2Frame)
          except LPStreamError:
            discard
      )
    defer:
      stallGate.cancelSoon()
    honestProto.started = true
    withSwitches:
      let (
        badSigPeer, badSlotPeer, unanchoredPeer, belowLibPeer,
        stalePeer, stalledPeer, honestPeer, client,
      ) = (
        startSwitch(), startSwitch(), startSwitch(), startSwitch(),
        startSwitch(), startSwitch(), startSwitch(), startSwitch(),
      )
      mountStaticBatchServer(badSigPeer, [badSigB2], onReset = badSigRejected)
      mountStaticBatchServer(badSlotPeer, [badSlotB2], onReset = badSlotRejected)
      mountStaticBatchServer(unanchoredPeer, [b3], onReset = unanchoredRejected)
      mountStaticBatchServer(belowLibPeer, [genesis, b1], onReset = belowLibRejected)
      mountStaticBatchServer(stalePeer, [b1], onReset = staleRejected)
      mountStalledServer(stalledPeer, stallGate)
      honestPeer.mount(honestProto)
      withClientSyncerWithDiscoveredOn(
        client,
        clientChain,
        peerProvider(
          badSigPeer.peerInfo.peerId,
          badSlotPeer.peerInfo.peerId,
          unanchoredPeer.peerInfo.peerId,
          belowLibPeer.peerInfo.peerId,
        ),
        peerProvider(
          stalePeer.peerInfo.peerId,
          stalledPeer.peerInfo.peerId,
          honestPeer.peerInfo.peerId,
        ),
      ):
        for peer in [
          badSigPeer, badSlotPeer, unanchoredPeer, belowLibPeer,
          stalePeer, stalledPeer, honestPeer,
        ]:
          await client.connect(peer.peerInfo.peerId, peer.peerInfo.addrs, forceDial = true)
        check:
          (await clientSyncer.processor.addBlock(b1Blk, b1id)).isOk
          await download_blocks(clientSyncer, b2id)
          not stallGate.finished
          clientChain.consensus.canonicalTip.id == b2id

  asyncTest "download_blocks advances past smaller peer batch cap without preempting new blocks":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(2), [])
      b1id = blockId(b1.header)
      b2 = childValidBlock(b1.header, b1id, SlotNumber(3), [])
      b2id = blockId(b2.header)
      b3 = childValidBlock(b2.header, b2id, SlotNumber(4), [])
      b3id = blockId(b3.header)
      b4 = childValidBlock(b3.header, b3id, SlotNumber(5), [])
      b4id = blockId(b4.header)
      fastReset = newAsyncEvent()
    var
      batch = 0
      fastCalls = 0
    withSwitches:
      let (cappedPeer, nextPeer, fastPeer, fullPeer, client) = (
        startSwitch(), startSwitch(), startSwitch(), startSwitch(), startSwitch(),
      )
      mountStaticBatchServer(cappedPeer, [b1, b2])
      mountStaticBatchServer(nextPeer, [b3, b4])
      mountStaticBatchServer(
        fastPeer, [b1, b2],
        onStream = (proc() {.gcsafe, raises: [].} = inc fastCalls),
        onReset = fastReset,
      )
      mountStaticBatchServer(fullPeer, [b1, b2, b3, b4], waitFor = fastReset)
      for peer in [cappedPeer, nextPeer, fastPeer, fullPeer]:
        await client.connect(peer.peerInfo.peerId, peer.peerInfo.addrs, forceDial = true)

      # 1. Alone against a 2-block cap (< MaxRequestBlocks), client advances past b1..b3 to b4.
      block:
        var clientChain = initTestChain(genesis, securityParam = 10)
        discard extendChainAfterGenesis(clientChain, 5)
        for blk in [b1, b2, b3]:
          check clientChain.tryApplyBlock(Block(header: blk.header, signature: blk.signature)).isOk
        let peers: PeerProvider = proc(): seq[PeerId] =
          inc batch
          if batch == 1: @[cappedPeer.peerInfo.peerId] else: @[nextPeer.peerInfo.peerId]
        withClientSyncerOn(client, clientChain, peers):
          check:
            await download_blocks(clientSyncer, b4id)
            batch == 2
            clientChain.consensus.hasBlock(b4id)

      # 2. Fast already-applied batch must not preempt a slower peer serving new blocks.
      block:
        var clientChain = initTestChain(genesis, securityParam = 10)
        discard extendChainAfterGenesis(clientChain, 5)
        for blk in [b1, b2, b3]:
          check clientChain.tryApplyBlock(Block(header: blk.header, signature: blk.signature)).isOk
        withClientSyncerOn(
          client, clientChain, peerProvider(fastPeer.peerInfo.peerId, fullPeer.peerInfo.peerId)
        ):
          check:
            await download_blocks(clientSyncer, b4id)
            fastCalls == 1
            clientChain.consensus.hasBlock(b4id)

  asyncTest "download_blocks snaps cursorHeight to shorter fork after mid-batch AlreadyApplied":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(2), [])
      b1id = blockId(b1.header)
      b2 = childValidBlock(b1.header, b1id, SlotNumber(3), [])
      b2Blk = childBlock(b1.header, b1id, SlotNumber(3), [])
      b2id = blockId(b2.header)
      b3 = childValidBlock(b2.header, b2id, SlotNumber(4), [])
      b3Blk = childBlock(b2.header, b2id, SlotNumber(4), [])
      b3id = blockId(b3.header)
      b4 = childValidBlock(b3.header, b3id, SlotNumber(5), [])
      b4id = blockId(b4.header)
      noMoreFrame =
        try:
          addPrefixLengthToPayload(encode(
            DownloadBlocksResponse(kind: dbrNoMoreBlocks),
            cryptarchiaSyncBincodeConfig,
          ))
        except BincodeError as exc:
          raiseAssert exc.msg
      b1Frame = framedBlockResp(b1)
      b2Frame = framedBlockResp(b2)
      forkChain = initTestChain(genesis, securityParam = 10)
    var
      round = 0
      activeProcessor: BlockProcessor
      forkAPrefix = newSeqOfCap[ValidBlock](5)
      parentHdr = genesis.header
      parentId = gid
    for slot in 1 .. 6:
      let blk = childValidBlock(parentHdr, parentId, SlotNumber(slot.uint64), [])
      check seedValidBlock(forkChain, blk)
      if slot <= 5:
        forkAPrefix.add(blk)
      parentHdr = blk.header
      parentId = blockId(blk.header)
    let midBatchProto = LPProtocol.new(
      codecs = @[testChainSyncProtocol],
      handler = proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
        defer:
          await noCancel conn.close()
        if (await readCryptarchiaPrefixedInner(conn, MaxSyncRequestWireSize)).isNone:
          return
        try:
          await writeCryptarchiaFramed(conn, b1Frame)
          doAssert waitUntil(forkChain.consensus.hasBlock(b1id))
          doAssert (await activeProcessor.addBlock(b2Blk, b2id)).isOk
          doAssert (await activeProcessor.addBlock(b3Blk, b3id)).isOk
          await writeCryptarchiaFramed(conn, b2Frame)
          await writeCryptarchiaFramed(conn, noMoreFrame)
        except LPStreamError:
          discard
    )
    midBatchProto.started = true

    withSwitches:
      let (tallForkPeer, midBatchPeer, oneBlockPeer, finalPeer, client) = (
        startSwitch(), startSwitch(), startSwitch(), startSwitch(), startSwitch(),
      )
      mountStaticBatchServer(tallForkPeer, forkAPrefix)
      midBatchPeer.mount(midBatchProto)
      mountStaticBatchServer(oneBlockPeer, [b3])
      mountStaticBatchServer(finalPeer, [b4])
      for peer in [tallForkPeer, midBatchPeer, oneBlockPeer, finalPeer]:
        await client.connect(peer.peerInfo.peerId, peer.peerInfo.addrs, forceDial = true)

      # Round 1 inflates cursorHeight to 5 on fork A; round 2 applies [b1, b2] with b2
      # concurrently AlreadyApplied (snapping cursorHeight to 2); round 3 advances past a
      # 1-block AlreadyApplied batch [b3] (height 3 < 5); round 4 delivers b4.
      let peers: PeerProvider = proc(): seq[PeerId] =
        inc round
        case round
        of 1: @[tallForkPeer.peerInfo.peerId]
        of 2: @[midBatchPeer.peerInfo.peerId]
        of 3: @[oneBlockPeer.peerInfo.peerId]
        else: @[finalPeer.peerInfo.peerId]
      withClientSyncerOn(client, forkChain, peers):
        activeProcessor = clientSyncer.processor
        check:
          await download_blocks(clientSyncer, b4id)
          round == 4
          forkChain.consensus.hasBlock(b4id)

suite "sync/initial_block_download (GetTip)":
  asyncTest "sendGetTipRequest round-trips over mounted sync handler":
    let
      genesis = testGenesisBlock()
      serverChain = initTestChain(genesis)
    withSyncPair(serverChain, initTestChain(genesis)):
      let tipResp = (await sendGetTipRequest(clientSyncer, server.peerInfo.peerId, 1.seconds)).get()
      check:
        tipResp.kind == gtrTip
        tipResp.tip == serverChain.consensus.canonicalTip

  asyncTest "sync handler rejects GetTip and DownloadBlocks requests while IBD is in progress":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      serverChain = initTestChain(genesis)
      clientChain = initTestChain(genesis)
      gate = Future[void].Raising([CancelledError]).init("test.stalled_ibd")
    defer:
      gate.cancelSoon()
    check seedValidBlock(serverChain, b1)
    withSwitches:
      let
        (server, client) = (startSwitch(), startSwitch())
        serverSyncer = Syncer.init(
          server, BlockProcessor.new(serverChain), testChainSyncProtocol, peerProvider(), peerProvider())
      mountStalledServer(client, gate)
      await server.connect(client.peerInfo.peerId, client.peerInfo.addrs, forceDial = true)
      serverSyncer.start(nil, nil, peerProvider(client.peerInfo.peerId))
      try:
        withClientSyncerOn(client, clientChain, peerProvider(server.peerInfo.peerId)):
          let tipResp = (await sendGetTipRequest(
            clientSyncer, server.peerInfo.peerId, 1.seconds)).get()
          check:
            tipResp.kind == gtrFailure
            serverChain.consensus.hasBlock(b1id)
            not (await download_blocks(clientSyncer, b1id))
            not clientChain.consensus.hasBlock(b1id)
      finally:
        await serverSyncer.stop()

suite "sync/initial_block_download (IBD requester loop)":
  asyncTest "initialBlockDownload with no configured peers completes without raising":
    await initialBlockDownload(Syncer(), nil)

  asyncTest "initialBlockDownload when peerProvider is nil or no peers are connected raises IBDFailure":
    expect IBDFailure:
      await initialBlockDownload(Syncer(peerProvider: peerProvider()), peerProvider())
    expect IBDFailure:
      await initialBlockDownload(Syncer(discoveredPeerProvider: peerProvider()), peerProvider())
    expect IBDFailure:
      await initialBlockDownload(
        Syncer(peerProvider: peerProvider(), discoveredPeerProvider: peerProvider()),
        peerProvider(),
        roundDelay = 1.milliseconds,
      )

  asyncTest "initialBlockDownload succeeds when peer tip is already in local tree":
    let genesis = testGenesisBlock()
    withSyncPair(initTestChain(genesis), initTestChain(genesis)):
      await initialBlockDownload(clientSyncer, peerProvider(server.peerInfo.peerId))

  asyncTest "initialBlockDownload raises when sync handler is not mounted":
    withSwitches:
      let (server, client) = (startSwitch(), startSwitch())
      withClientSyncerOn(client, initTestChain(testGenesisBlock()), peerProvider(server.peerInfo.peerId)):
        await client.connect(server.peerInfo.peerId, server.peerInfo.addrs, forceDial = true)
        expect IBDFailure:
          await initialBlockDownload(
            clientSyncer, peerProvider(server.peerInfo.peerId), roundDelay = 1.milliseconds)

  asyncTest "initialBlockDownload succeeds when peer chain is taller and download sends blocks":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      serverChain = initTestChain(genesis)
      clientChain = initTestChain(genesis)
    check:
      seedValidBlock(serverChain, b1)
      serverChain.consensus.canonicalTip.id == b1id
    withSyncPair(serverChain, clientChain):
      await initialBlockDownload(
        clientSyncer, peerProvider(server.peerInfo.peerId), roundDelay = 10.milliseconds)
      check:
        clientChain.consensus.hasBlock(b1id)
        clientSyncer.processor.consensus.canonicalTip.id == b1id

  asyncTest "initialBlockDownload continues gracefully when downloaded block is in flight":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1Valid = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1 = childBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      b2Valid = childValidBlock(b1.header, b1id, SlotNumber(2), [])
      b2 = childBlock(b1.header, b1id, SlotNumber(2), [])
      b2id = blockId(b2.header)
      serverChain = initTestChain(genesis)
      clientChain = initTestChain(genesis)
    check:
      seedValidBlock(serverChain, b1Valid)
      seedValidBlock(serverChain, b2Valid)
      serverChain.consensus.canonicalTip.id == b2id
    withSyncPair(serverChain, clientChain):
      # Queue b1 ahead of time so it is in-flight when IBD processes the downloaded batch
      let fGossip = clientSyncer.processor.addBlock(b1, b1id)
      await initialBlockDownload(
        clientSyncer, peerProvider(server.peerInfo.peerId), roundDelay = 10.milliseconds)
      check:
        (await fGossip).isOk
        clientChain.consensus.hasBlock(b1id)
        clientChain.consensus.hasBlock(b2id)
        clientSyncer.processor.consensus.canonicalTip.id == b2id

  asyncTest "initialBlockDownload queries GetTip from bootstrapPeerProvider and downloads from peerProvider":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      trustedChain = initTestChain(genesis)
      downloadChain = initTestChain(genesis)
      clientChain = initTestChain(genesis)
    check:
      seedValidBlock(trustedChain, b1)
      seedValidBlock(downloadChain, b1)

    withSwitches:
      let (trustedPeer, failingPeer, downloadPeer, client) =
        (startSwitch(), startSwitch(), startSwitch(), startSwitch())
      mountTestServer(trustedPeer, trustedChain)
      mountTestServer(downloadPeer, downloadChain)
      var calls = 0
      let dynamicPeers: PeerProvider = proc(): seq[PeerId] =
        inc calls
        if calls == 1:
          @[failingPeer.peerInfo.peerId]
        else:
          @[failingPeer.peerInfo.peerId, downloadPeer.peerInfo.peerId]
      withClientSyncerOn(client, clientChain, dynamicPeers):
        await client.connect(trustedPeer.peerInfo.peerId, trustedPeer.peerInfo.addrs, forceDial = true)
        await client.connect(failingPeer.peerInfo.peerId, failingPeer.peerInfo.addrs, forceDial = true)
        await client.connect(downloadPeer.peerInfo.peerId, downloadPeer.peerInfo.addrs, forceDial = true)
        await initialBlockDownload(
          clientSyncer,
          peerProvider(failingPeer.peerInfo.peerId, trustedPeer.peerInfo.peerId),
          roundDelay = 10.milliseconds,
        )
        check:
          calls >= 2
          clientChain.consensus.hasBlock(b1id)
          clientChain.consensus.canonicalTip.id == b1id

  asyncTest "initialBlockDownload retries GetTip with backoff on staggered server startup":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      serverChain = initTestChain(genesis)
      clientChain = initTestChain(genesis)
      ibdGate = Future[void].Raising([CancelledError]).init("test.server_ibd")
    defer:
      if not ibdGate.finished:
        ibdGate.cancelSoon()
    check seedValidBlock(serverChain, b1)

    var tipQueries = 0
    withSwitches:
      let
        (server, client) = (startSwitch(), startSwitch())
        serverSyncer = Syncer.init(
          server, BlockProcessor.new(serverChain), testChainSyncProtocol, nil, nil)
        bootstrapPeers: PeerProvider = proc(): seq[PeerId] =
          inc tipQueries
          if tipQueries == 2:
            ibdGate.complete()
          @[server.peerInfo.peerId]
      serverSyncer.ibdFut = ibdGate
      mountCryptarchiaSyncHandler(serverSyncer)
      withClientSyncerOn(client, clientChain, peerProvider(server.peerInfo.peerId)):
        await client.connect(server.peerInfo.peerId, server.peerInfo.addrs, forceDial = true)
        await initialBlockDownload(clientSyncer, bootstrapPeers, roundDelay = 5.milliseconds)
        check:
          tipQueries == 3
          clientChain.consensus.hasBlock(b1id)
          clientChain.consensus.canonicalTip.id == b1id

  asyncTest "initialBlockDownload times out stalled bootstrap peer on GetTip":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      goodChain = initTestChain(genesis)
      clientChain = initTestChain(genesis)
      gate = Future[void].Raising([CancelledError]).init("test.stalled_peer")
    defer:
      gate.cancelSoon()
    check seedValidBlock(goodChain, b1)

    withSwitches:
      let
        (stalledPeer, goodPeer, client) = (startSwitch(), startSwitch(), startSwitch())
        peers = peerProvider(stalledPeer.peerInfo.peerId, goodPeer.peerInfo.peerId)
      mountStalledServer(stalledPeer, gate)
      mountTestServer(goodPeer, goodChain)
      withClientSyncerOn(client, clientChain, peers):
        await client.connect(stalledPeer.peerInfo.peerId, stalledPeer.peerInfo.addrs, forceDial = true)
        await client.connect(goodPeer.peerInfo.peerId, goodPeer.peerInfo.addrs, forceDial = true)
        await initialBlockDownload(
          clientSyncer,
          peers,
          roundDelay = 5.milliseconds,
          tipTimeout = 50.milliseconds,
        )
        check:
          clientChain.consensus.hasBlock(b1id)
          clientChain.consensus.canonicalTip.id == b1id

  asyncTest "initialBlockDownload syncs diverging forks from multiple bootstrap peers":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      a1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      a2 = childValidBlock(a1.header, blockId(a1.header), SlotNumber(2), [])
      idA2 = blockId(a2.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(2), [])
      b2 = childValidBlock(b1.header, blockId(b1.header), SlotNumber(3), [])
      b3 = childValidBlock(b2.header, blockId(b2.header), SlotNumber(4), [])
      idB3 = blockId(b3.header)
      peer1Chain = initTestChain(genesis, securityParam = 5)
      peer2Chain = initTestChain(genesis, securityParam = 5)
      clientChain = initTestChain(genesis, securityParam = 5)
    check:
      seedValidBlock(peer1Chain, a1)
      seedValidBlock(peer1Chain, a2)
      seedValidBlock(peer2Chain, b1)
      seedValidBlock(peer2Chain, b2)
      seedValidBlock(peer2Chain, b3)

    withSwitches:
      let
        (peer1, peer2, client) = (startSwitch(), startSwitch(), startSwitch())
        peers = peerProvider(peer1.peerInfo.peerId, peer2.peerInfo.peerId)
      mountTestServer(peer1, peer1Chain)
      mountTestServer(peer2, peer2Chain)
      withClientSyncerOn(client, clientChain, peers):
        await client.connect(peer1.peerInfo.peerId, peer1.peerInfo.addrs, forceDial = true)
        await client.connect(peer2.peerInfo.peerId, peer2.peerInfo.addrs, forceDial = true)
        await initialBlockDownload(clientSyncer, peers, roundDelay = 5.milliseconds)
        check:
          clientChain.consensus.hasBlock(idA2)
          clientChain.consensus.hasBlock(idB3)
          clientChain.consensus.canonicalTip.id == idB3

  asyncTest "initialBlockDownload progresses past already-applied first batch to peer tip":
    const
      k = uint64(MaxRequestBlocks + 10)
      s129 = SlotNumber(uint64(MaxRequestBlocks + 2))
      s130 = SlotNumber(uint64(MaxRequestBlocks + 3))
    let
      genesis = testGenesisBlock()
      serverChain = initTestChain(genesis, securityParam = k)
      clientChain = initTestChain(genesis, securityParam = k)
      clientForkTip = extendChainAfterGenesis(clientChain, MaxRequestBlocks + 1)
      idB128 = extendChainAfterGenesis(serverChain, MaxRequestBlocks, startSlot = 2)
      b128Hdr = serverChain.blockStore.getBlock(idB128).get.header
      b129 = childValidBlock(b128Hdr, idB128, s129, [])
      b130 = childValidBlock(b129.header, blockId(b129.header), s130, [])
      targetTip = blockId(b130.header)
    withSyncPair(serverChain, clientChain):
      # Apply fork B's first batch (128 blocks) on client while canonicalTip stays on fork A (129 blocks).
      check:
        await download_blocks(clientSyncer, idB128)
        clientChain.consensus.canonicalTip.id == clientForkTip
        seedValidBlock(serverChain, b129)
        seedValidBlock(serverChain, b130)
      await initialBlockDownload(
        clientSyncer, peerProvider(server.peerInfo.peerId), roundDelay = 5.milliseconds)
      check clientChain.consensus.canonicalTip.id == targetTip

  asyncTest "initialBlockDownload recovers on next round after peer serves invalid block":
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      b1 = childValidBlock(genesis.header, gid, SlotNumber(1), [])
      b1id = blockId(b1.header)
      b2 = childValidBlock(b1.header, b1id, SlotNumber(2), [])
      b2id = blockId(b2.header)
      badB2 = mkChildValidBlock(b1.header, b1id, SlotNumber(2))
      goodChain = initTestChain(genesis)
      clientChain = initTestChain(genesis)
    check:
      seedValidBlock(goodChain, b1)
      seedValidBlock(goodChain, b2)

    withSwitches:
      let (badPeer, goodPeer, client) = (startSwitch(), startSwitch(), startSwitch())
      mountStaticBatchServer(badPeer, [b1, badB2])
      mountTestServer(goodPeer, goodChain)
      var calls = 0
      let dynamicPeers: PeerProvider = proc(): seq[PeerId] =
        inc calls
        if calls == 1:
          @[badPeer.peerInfo.peerId]
        else:
          @[goodPeer.peerInfo.peerId]
      withClientSyncerOn(client, clientChain, dynamicPeers):
        await client.connect(badPeer.peerInfo.peerId, badPeer.peerInfo.addrs, forceDial = true)
        await client.connect(goodPeer.peerInfo.peerId, goodPeer.peerInfo.addrs, forceDial = true)
        await initialBlockDownload(
          clientSyncer,
          peerProvider(goodPeer.peerInfo.peerId),
          roundDelay = 10.milliseconds,
        )
        check:
          calls >= 2
          clientChain.consensus.hasBlock(b1id)
          clientChain.consensus.hasBlock(b2id)
          clientChain.consensus.canonicalTip.id == b2id

suite "LBP2PNode cryptarchia IBD at startup":
  asyncTest "bootstrap peer serves chain; client syncs chain and fires onIbdComplete on start()":
    let
      genesis = testGenesisBlock()
      chainBootstrap = initTestChain(genesis)
      tipId = extendChainAfterGenesis(chainBootstrap, 10)
      chainClient = initTestChain(genesis)
      peers = await createBootstrapPeers()
    mountTestServer(peers.listener.switch, chainBootstrap)

    var ibdCompleted = false
    try:
      withClientSyncerOn(
        peers.dialer.switch,
        chainClient,
        proc(): seq[PeerId] = peers.dialer.connectedPeerIds(),
      ):
        clientSyncer.discoveredPeerProvider = proc(): seq[PeerId] = peers.dialer.discoveredPeerIds()
        await peers.listener.start()
        await peers.dialer.start()
        discard await peers.dialer.waitForBootstrapPeers()
        clientSyncer.start(
          proc() {.gcsafe, raises: [].} = ibdCompleted = true,
          nil,
          proc(): seq[PeerId] = peers.dialer.connectedBootstrapPeerIds(),
        )
        check:
          waitUntil(ibdCompleted, 5.seconds)
          chainClient.consensus.canonicalTip.id == tipId
    finally:
      await allFutures(peers.dialer.stop(), peers.listener.stop())

{.pop.}
