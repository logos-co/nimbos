# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[options, os, sequtils, strutils],
  chronos/unittest2/asynctests,
  libp2p/[switch, multiaddress, peerid, peerstore],
  libp2p/protocols/connectivity/autonatv2/[types, client],
  libp2p/protocols/pubsub/gossipsub,
  ../testutil,
  ../logos_chain/sync/helpers,
  ../../logos_chain/conf,
  ../../logos_chain/core/types,
  ../../logos_chain/core/mantle/[operations, tx_types, tx_hashing],
  ../../logos_chain/networking/network,
  ../../logos_chain/sync/[syncer, sync_server],
  ../../logos_chain/[node, fork_choice_lifecycle],
  ../../logos_chain/deployment/deployment_settings,
  ../core/mantle/test_helpers

from libp2p/protocols/connectivity/autonat/types import NetworkReachability
from libp2p/crypto/ed25519/ed25519 import sign

const
  autonatV2DialBackProto = $AutonatV2Codec.DialBack
  TestMempoolTopic = "/logos-blockchain-test/mempool/1.0.0"
  TestProposalTopic = "/logos-blockchain-test/cryptarchia/1.0.0"
  OtherIdentifyProtocolName = "/logos-blockchain-other-deployment/identify"

func autonatV2ClientOf(node: LBP2PNode): AutonatV2Client =
  let i = node.switch.ms.handlers.findIt(it.protocol.codec == autonatV2DialBackProto)
  doAssert i >= 0, "AutonatV2Client not mounted on LBP2PNode"
  AutonatV2Client(node.switch.ms.handlers[i].protocol)

proc createDeploymentNode(kadName, identifyName: string): LBP2PNode =
  var deployment: DeploymentSettings
  deployment.network.kademliaProtocolName = kadName
  deployment.network.identifyProtocolName = identifyName
  let conf = LBNodeConf(
    cmd: BNStartUpCmd.lbNode,
    logosNetwork: LogosNetworkKind.Testnet,
    listenAddress: some(TestLoopbackIp),
    maxPeers: 4,
  )
  createLBP2PNode(
    getTestHmacRng(), networkConfig(conf, deployment), getRandomNetKeys()
  ).expect("valid node")

suite "P2P stack — transport and reachability (Logos Chain / libp2p spec)":
  asyncTest "QUIC quic-v1 listen: switch binds and accepts on configured listen multiaddr":
    let node1 = await startTestNode("p2p-test-node1", maxPeers = 4)
    # Keep startup/stop scoped so sockets are released promptly.
    let listenMa = $node1.switch.peerInfo.listenAddrs[0]
    let fullAddrs = node1.switch.peerInfo.fullAddrs().tryGet()
    check fullAddrs.anyIt(($it).contains(listenMa))

    var sw2: Switch = nil
    try:
      # Create a plain libp2p switch (not LBNode) that uses QUIC transport.
      let keys2 = getRandomNetKeys()
      sw2 = await startQuicTestSwitch(keys2)

      # Connect (transport-level) to validate inbound QUIC upgrading works.
      await sw2.connect(
        node1.switch.peerInfo.peerId,
        node1.switch.peerInfo.addrs,
        forceDial = true
      )
    finally:
      if not sw2.isNil:
        await sw2.stop()
      await node1.stop()

  asyncTest "Public advertisement: reachable multiaddr matches /{ip}/udp/{port}/quic-v1/p2p/{peer_id}":
    let node = await startTestNode("p2p-test-node1", maxPeers = 4)
    # Ensure clean shutdown even if assertions fail.
    try:
      let
        peerIdStr = $node.switch.peerInfo.peerId
        listenMa = $node.switch.peerInfo.listenAddrs[0]
        fullAddrs = node.switch.peerInfo.fullAddrs().tryGet()

      check fullAddrs.anyIt(($it).contains(listenMa) and ($it).contains("/p2p/" & peerIdStr))
    finally:
      await node.stop()

  asyncTest "Explicit advertisement: configured --advertised-address appears in node announcedAddresses":
    let rng = getTestHmacRng()
    let net = NetworkConfig(
      listenAddress: some(parseIpAddress("127.0.0.1")),
      quicPort: Port(9000),
      announcedAddresses: announcedAddresses(@[
        parseUri("quic://198.51.100.1:4433"),
        parseUri("quic://203.0.113.5"),
        parseUri("quic://[2001:db8::1]:5001"),
      ], Port(9000)),
      kadProtocolName: TestKadProtocolName,
      maxPeers: 4,
      hardMaxPeers: some(4),
      agentString: "p2p-test-advertised",
    )
    check net.announcedAddresses.len == 3

    let node = createLBP2PNode(rng, net, getRandomNetKeys()).valueOr:
      fail("createLBP2PNode failed: " & $error)

    check node.announcedAddresses.len == 3
    check $node.announcedAddresses[0] == "/ip4/198.51.100.1/udp/4433/quic-v1"
    check $node.announcedAddresses[1] == "/ip4/203.0.113.5/udp/9000/quic-v1"
    check $node.announcedAddresses[2] == "/ip6/2001:db8::1/udp/5001/quic-v1"
    check node.switch.peerInfo.announcedAddrs.len == 3

  asyncTest "Lifecycle: network start and stop release listeners and pending dials cleanly":
    let node = await startTestNode("p2p-test-node1", maxPeers = 4)
    await node.stop()

suite "P2P stack — bootstrap and discovery":
  asyncTest "Bootstrap dial: node connects from /ip4/.../udp/.../p2p/{peerId} bootstrap multiaddr":
    let peers = await createBootstrapPeers()
    try:
      await peers.dialer.start()

      check waitUntil(peers.dialer.switch.isConnected(peers.listenerPeerId))
    finally:
      await peers.dialer.stop()
      await peers.listener.stop()

  test "Bootstrap multiaddr: loadBootstrapNodes accepts /dns4/.../udp/.../quic-v1/p2p/...":
    ## Full DNS dial integration depends on the resolver; ip4 bootstrap covers
    ## the dial path. This validates Logos Chain bootstrap string parsing for DNS.
    const dnsPort = Port(5011)
    let
      peerId = getRandomPeerId()
      dnsBootstrap =
        "/dns4/localhost/udp/" & $dnsPort & "/quic-v1/p2p/" & $peerId
      netCfg = NetworkConfig(bootstrapNodes: @[dnsBootstrap])
      nodes = loadBootstrapNodes(netCfg)
    check:
      nodes.len == 1
      nodes[0][0] == peerId

  asyncTest "After bootstrap: libp2p QUIC session stays up (decentralized DHT deferred)":
    ## Peer pool admission still depends on Eth2-style protocol handshakes; we
    ## assert libp2p-level connectivity from the bootstrap multiaddr path.
    let peers = await createBootstrapPeers()
    try:
      await peers.dialer.start()

      check waitUntil(peers.dialer.switch.isConnected(peers.listenerPeerId))
      await sleepAsync(50.milliseconds)
      check peers.dialer.switch.isConnected(peers.listenerPeerId)
    finally:
      await peers.dialer.stop()
      await peers.listener.stop()

suite "P2P stack — protocol negotiation and Identify":
  asyncTest "Multistream: connection negotiates an application protocol by exact protocol ID string":
    let node1 = await startTestNode("p2p-ms-1", maxPeers = 4)
    let node2 = await startTestNode("p2p-ms-2", maxPeers = 4)
    try:
      let pid2 = node2.switch.peerInfo.peerId
      let conn = await node1.switch.dial(
        pid2,
        node2.switch.peerInfo.addrs,
        TestKadProtocolName
      )
      check not isNil(conn)
      await conn.close()
    finally:
      await node1.stop()
      await node2.stop()

  asyncTest "Kademlia: a node accepts the protocol name of the deployment settings":
    # The dial fails if the listener mounts a name that the --network option
    # selects, and not the name of the deployment settings.
    const deploymentKadName = "/logos-blockchain-test-deployment/kad/1.0.0"
    let
      listener = createDeploymentNode(deploymentKadName, TestIdentifyProtocolName)
      dialer = createTestNode("p2p-kad-deployment", maxPeers = 4)
    try:
      await listener.startListening()
      await dialer.startListening()
      let conn = await dialer.switch.dial(
        listener.switch.peerInfo.peerId,
        listener.switch.peerInfo.addrs,
        deploymentKadName,
      )
      check not isNil(conn)
      await conn.close()
    finally:
      await dialer.stop()
      await listener.stop()

  asyncTest "Identify: peers send the configured protocol name and admit each other":
    const deploymentIdentifyName = "/logos-blockchain-test-deployment/identify"
    let
      listener = createDeploymentNode(TestKadProtocolName, deploymentIdentifyName)
      dialer = createDeploymentNode(TestKadProtocolName, deploymentIdentifyName)
    try:
      await listener.startListening()
      await dialer.startListening()
      let
        listenerPid = listener.switch.peerInfo.peerId
        dialerPid = dialer.switch.peerInfo.peerId
      await dialer.switch.connect(
        listenerPid, listener.switch.peerInfo.addrs, forceDial = true)
      # Fails if the deployment name does not reach the remote peer, or if a
      # matching peer is not admitted on either side.
      check:
        waitUntil(dialer.peerPool.hasPeer(listenerPid))
        waitUntil(listener.peerPool.hasPeer(dialerPid))
        dialer.switch.peerStore[ProtoVersionBook][listenerPid] == deploymentIdentifyName
        listener.switch.peerStore[ProtoVersionBook][dialerPid] == deploymentIdentifyName
    finally:
      await dialer.stop()
      await listener.stop()

  asyncTest "Identify: a node rejects an inbound peer with a different Identify protocol name":
    # Fails if the node admits an inbound peer without the Identify check. The
    # plain switch does no check, so only the node can close the link; the
    # switch can learn late that the QUIC session closed, so check the node.
    let node = await startTestNode("p2p-identify-inbound-mismatch", maxPeers = 4)
    var sw: Switch = nil
    try:
      sw = await startQuicTestSwitch(protoVersion = OtherIdentifyProtocolName)
      let
        nodePid = node.switch.peerInfo.peerId
        swPid = sw.peerInfo.peerId
      try:
        await sw.connect(nodePid, node.switch.peerInfo.addrs, forceDial = true)
      except DialFailedError:
        discard # the node can close the link before the switch's Identify ends
      # The node's Identify of the switch completed, so the check closed the
      # link, not an Identify failure.
      check:
        waitUntil(not node.switch.isConnected(swPid))
        node.switch.peerStore[ProtoBook][swPid].len > 0
        node.seenTableContains(swPid)
        not node.peerPool.hasPeer(swPid)
    finally:
      if not sw.isNil:
        await sw.stop()
      await node.stop()

  asyncTest "Identify: a node rejects an outbound peer with a different Identify protocol name":
    # Fails if connectViaConnQueue reports a connected peer that the Identify
    # check did not admit.
    let node = await startTestNode("p2p-identify-outbound-mismatch", maxPeers = 4)
    var sw: Switch = nil
    try:
      await node.start()
      sw = await startQuicTestSwitch(protoVersion = OtherIdentifyProtocolName)
      let swPid = sw.peerInfo.peerId
      check:
        not await connectViaConnQueue(
          node, PeerAddr(peerId: swPid, addrs: sw.peerInfo.addrs),
          alwaysAllowPeer, 3.seconds)
        waitUntil(not node.switch.isConnected(swPid))
        # Identify completed, so the check failed the dial, not the transport.
        node.switch.peerStore[ProtoBook][swPid].len > 0
        node.seenTableContains(swPid)
        not node.peerPool.hasPeer(swPid)
    finally:
      if not sw.isNil:
        await sw.stop()
      await node.stop()

  asyncTest "Identify exchange: peers report protocol support compatible with NAT / AutoNAT discovery needs":
    let node1 = await startTestNode("p2p-ident-1", maxPeers = 4)
    let node2 = await startTestNode("p2p-ident-2", maxPeers = 4)
    try:
      let pid2 = node2.switch.peerInfo.peerId
      await node1.switch.connect(
        pid2, node2.switch.peerInfo.addrs, forceDial = true)
      check node1.switch.isConnected(pid2)

      # Verify Identify exchange populates the remote peer's protocols in peerStore
      check waitUntil(autonatV2DialBackProto in node1.switch.peerStore[ProtoBook][pid2])
      let remoteProtos = node1.switch.peerStore[ProtoBook][pid2]
      check autonatV2DialBackProto in remoteProtos
      check TestKadProtocolName in remoteProtos
    finally:
      await node1.stop()
      await node2.stop()

suite "P2P stack — NAT and AutoNAT v2":
  asyncTest "AutoNAT v2: dial-request and dial-back prove loopback reachability":
    ## Bootstrap only checks QUIC; AutoNAT is the dialer asking the listener to
    ## dial-back to the dialer's advertised addrs (second QUIC session).
    let peers = await createBootstrapPeers()
    try:
      await peers.dialer.startListening()
      await peers.dialer.start()

      check waitUntil(peers.dialer.switch.isConnected(peers.listenerPeerId))
      await peers.dialer.switch.peerInfo.update()

      let testAddrs = peers.dialer.switch.peerInfo.addrs
      check testAddrs.len > 0

      let resp = await autonatV2ClientOf(peers.dialer).sendDialRequest(
        peers.listenerPeerId, testAddrs)
      check resp.reachability == NetworkReachability.Reachable
      check resp.dialResp.status == ResponseStatus.Ok
      check resp.dialResp.dialStatus == Opt.some(DialStatus.Ok)
    finally:
      await peers.dialer.stop()
      await peers.listener.stop()

proc initTestLBNode(
    network: LBP2PNode,
    genesis: ValidBlock,
    dataDir: string,
): LBNode =
  let bp = BlockProcessor.new(initTestChain(genesis))
  bp.start()
  LBNode(
    network: network,
    config: LBNodeConf(dataDirFlag: some(OutDir(dataDir))),
    eraNetwork: EraNetworkConfig(
      mempoolTopic: TestMempoolTopic, proposalTopic: TestProposalTopic),
    processor: bp,
    lifecycle: ForkChoiceLifecycle.init(bp, dataDir, prolongedBootstrapDuration = chronos.ZeroDuration),
    shutdownEvent: newAsyncEvent()
  )

proc stopTestNode(node: LBNode) {.async.} =
  if node.syncer != nil:
    await node.syncer.stop()
  await node.lifecycle.stop()
  await node.processor.stop()

suite "P2P stack — GossipSub topics (Logos Chain wire topics)":
  asyncTest "GossipSub: subscribes, broadcasts, and ingests transactions":
    withTempDir(tmpDir, "test_p2p_gossip_tx"):
      let
        peers = await createBootstrapPeers()
        genesis = createGenesisBlock(testValidGenesisTx())
        listenerNode = initTestLBNode(peers.listener, genesis, tmpDir / "listener")
        dialerNode = initTestLBNode(peers.dialer, genesis, tmpDir / "dialer")
      try:
        await listenerNode.initializeNetworking()
        await dialerNode.initializeNetworking()

        check:
          waitUntil(peers.dialer.switch.isConnected(peers.listenerPeerId))
          listenerNode.network.isSubscribed(TestMempoolTopic)

        let sampleTx = validSignedTxWithOps(1, 1)

        # Wait until GossipSub exchanges topic subscriptions and broadcast reaches listener
        check:
          waitUntil((await peers.dialer.broadcast(TestMempoolTopic, sampleTx.hashed)).isOk)
          waitUntil(listenerNode.processor.mempool.len > 0)

        let txItem = listenerNode.processor.mempool.get(sampleTx.hash)
        check txItem.get.tx.ops.len == 1

        # Duplicate tx sent to processTx should return Ignore and not duplicate in mempool
        let dupRes = listenerNode.processor.processTx(sampleTx.hashed, peers.dialer.switch.peerInfo.peerId)
        check:
          dupRes == ValidationResult.Ignore
          listenerNode.processor.mempool.len == 1

        # Malformed / Invalid: Corrupt cryptographic signature on new tx
        let validHtx = hashedSignedTxWithOps(1, 999)
        var corruptSigTx = validHtx.signedTx
        corruptSigTx.opProofs[0].ed25519SigProof.data[0] = 0xFF
        let corruptHtx = mkHashedSignedTx(corruptSigTx, validHtx.hash)
        check:
          listenerNode.processor.processTx(corruptHtx, peers.dialer.switch.peerInfo.peerId) == ValidationResult.Reject
          listenerNode.processor.mempool.len == 1

        # Large tx (> 64 KiB) verifies GossipBincodeConfig handles messages exceeding default 64 KiB bincode limit
        var largeCid: ChannelId
        largeCid[0] = 77
        let
          largePayload = ChannelInscribePayload(
            channelId: largeCid,
            inscription: newSeq[byte](70_000),
            parent: default(Hash32),
            signer: testTxKeyPair.pubkey,
          )
          largeOp = createChannelInscribeOp(largePayload)
          largeMtx = MantleTx(ops: @[largeOp])
          largeTxHash = mantleTxHash(largeMtx).get
          largeSig = sign(testTxKeyPair.seckey, largeTxHash)
          largeTx = SignedMantleTx(
            tx: largeMtx,
            opProofs: @[OpProof(kind: opfChannelInscribe, ed25519SigProof: largeSig)],
          )
          largeHtx = mkHashedSignedTx(largeTx, largeTxHash)
        check:
          largeTx.byteLen > 65536
          waitUntil((await peers.dialer.broadcast(TestMempoolTopic, largeHtx)).isOk)
          waitUntil(listenerNode.processor.mempool.len == 2)
      finally:
        await dialerNode.stopTestNode()
        await listenerNode.stopTestNode()
        await peers.dialer.stop()
        await peers.listener.stop()

  asyncTest "GossipSub: subscribes, broadcasts, and applies proposals via local reconstruction":
    withTempDir(tmpDir, "test_p2p_gossip_proposals"):
      let
        peers = await createBootstrapPeers()
        genesis = createGenesisBlock(testValidGenesisTx())
        listenerNode = initTestLBNode(peers.listener, genesis, tmpDir / "listener")
        dialerNode = initTestLBNode(peers.dialer, genesis, tmpDir / "dialer")
      try:
        await listenerNode.initializeNetworking()
        await dialerNode.initializeNetworking()

        check waitUntil(peers.dialer.switch.isConnected(peers.listenerPeerId))

        let
          sampleBlock = childValidBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [])
          sampleProposal = Proposal(
            header: sampleBlock.header,
            references: default(References),
            signature: sampleBlock.signature
          )

        # Wait until GossipSub exchanges topic subscriptions and broadcast reaches listener
        check:
          waitUntil((await peers.dialer.broadcast(TestProposalTopic, sampleProposal)).isOk)
          waitUntil(listenerNode.processor.consensus.hasBlock(blockId(sampleProposal.header)))
          listenerNode.processor.consensus.canonicalTip.id == blockId(sampleProposal.header)

        # Verify reconstructed block content matches proposal
        let reconstructedBlock = listenerNode.processor.blockStore.getBlock(blockId(sampleProposal.header)).get()
        check:
          reconstructedBlock.header == sampleProposal.header
          reconstructedBlock.signature == sampleProposal.signature
          reconstructedBlock.txs.len == 0

        # Broadcast proposal referencing a missing transaction (not in listener's mempool)
        let
          missingTx = minimalValidSignedTx()
          missingBlock = childValidBlock(
            sampleProposal.header, blockId(sampleProposal.header), SlotNumber(2), [missingTx])
          missingProposal = Proposal(
            header: missingBlock.header,
            references: References(@[txReference(missingTx.hash)]),
            signature: missingBlock.signature
          )

        check waitUntil((await peers.dialer.broadcast(TestProposalTopic, missingProposal)).isOk)
        # Wait a brief moment to ensure validation ran and rejected it without adding to consensus
        await sleepAsync(chronos.milliseconds(25))
        check not listenerNode.processor.consensus.hasBlock(blockId(missingProposal.header))

        # Malformed / Invalid: Proposal with unknown parent block
        var unknownParentProposal = sampleProposal
        unknownParentProposal.header.parentBlock[0] = 0xDE
        unknownParentProposal.header.parentBlock[1] = 0xAD
        unknownParentProposal.header.slot = SlotNumber(3)
        check waitUntil((await peers.dialer.broadcast(TestProposalTopic, unknownParentProposal)).isOk)
        await sleepAsync(chronos.milliseconds(25))
        check not listenerNode.processor.consensus.hasBlock(blockId(unknownParentProposal.header))

        # Malformed / Invalid: Proposal with future slot beyond wallclock
        var futureProposal = sampleProposal
        futureProposal.header.slot = listenerNode.processor.currentWallclockSlot() + SlotNumber(100)
        check waitUntil((await peers.dialer.broadcast(TestProposalTopic, futureProposal)).isOk)
        await sleepAsync(chronos.milliseconds(25))
        check not listenerNode.processor.consensus.hasBlock(blockId(futureProposal.header))
      finally:
        await dialerNode.stopTestNode()
        await listenerNode.stopTestNode()
        await peers.dialer.stop()
        await peers.listener.stop()

  asyncTest "GossipSub deferred topic subscription: defers block topic while IBD is in progress":
    withTempDir(tmpDir, "test_p2p_defer_ibd"):
      let
        peers = await createBootstrapPeers()
        genesis = createGenesisBlock(testValidGenesisTx())
        gid = blockId(genesis.header)
        listenerNode = initTestLBNode(peers.listener, genesis, tmpDir / "listener")
        dialerNode = initTestLBNode(peers.dialer, genesis, tmpDir / "dialer")
        pendingFut = Future[void].Raising([CancelledError]).init("ibd_pending")

      # Mount a pending sync handler on listener so dialer's IBD stays in progress
      let pendingProto = LPProtocol.new(
        codecs = @[testChainSyncProtocol],
        handler = proc(conn: Connection, proto: string) {.async: (raises: [CancelledError]).} =
          await pendingFut
      )
      pendingProto.started = true
      peers.listener.switch.mount(pendingProto)

      dialerNode.syncer = Syncer.init(
        peers.dialer.switch,
        dialerNode.processor,
        testChainSyncProtocol,
        proc(): seq[PeerId] = dialerNode.network.connectedPeerIds(),
      )

      try:
        await listenerNode.initializeNetworking()
        await dialerNode.initializeNetworking()

        check:
          waitUntil(peers.dialer.switch.isConnected(peers.listenerPeerId))
          # Mempool topic is subscribed immediately on startup
          dialerNode.network.isSubscribed(TestMempoolTopic)
          # Block topic is NOT subscribed while IBD is in progress
          not dialerNode.network.isSubscribed(TestProposalTopic)

        # Broadcasting on block topic fails because dialer is not subscribed
        let
          b1 = childBlock(genesis.header, gid, SlotNumber(1), [])
          id1 = blockId(b1.header)
          p1 = Proposal(header: b1.header, references: default(References), signature: b1.signature)
          bcastRes = await peers.listener.broadcast(TestProposalTopic, p1)

        check:
          bcastRes.isErr
          bcastRes.error == "No peers on libp2p topic"
          not dialerNode.processor.consensus.hasBlock(id1)
      finally:
        pendingFut.cancelSoon()
        await dialerNode.stopTestNode()
        await listenerNode.stopTestNode()
        await peers.dialer.stop()
        await peers.listener.stop()

  asyncTest "GossipSub deferred topic subscription: subscribes block topic and ingests proposals after IBD completes":
    withTempDir(tmpDir, "test_p2p_ibd_complete"):
      let
        peers = await createBootstrapPeers()
        genesis = createGenesisBlock(testValidGenesisTx())
        gid = blockId(genesis.header)
        listenerNode = initTestLBNode(peers.listener, genesis, tmpDir / "listener")
        dialerNode = initTestLBNode(peers.dialer, genesis, tmpDir / "dialer")

      # Add block b1 to listener (serving bootstrap node) and mount sync server on listener
      let
        b1 = childBlock(genesis.header, gid, SlotNumber(1), [])
        id1 = blockId(b1.header)
      check (await listenerNode.processor.addBlock(b1, id1)).isOk
      mountCryptarchiaSyncHandler(Syncer.init(peers.listener.switch, listenerNode.processor, testChainSyncProtocol, nil))

      dialerNode.syncer = Syncer.init(
        peers.dialer.switch,
        dialerNode.processor,
        testChainSyncProtocol,
        proc(): seq[PeerId] = dialerNode.network.connectedPeerIds(),
      )

      try:
        await listenerNode.initializeNetworking()
        await dialerNode.initializeNetworking()

        check:
          waitUntil(peers.dialer.switch.isConnected(peers.listenerPeerId))
          # 1. Dialer syncs b1 from listener via IBD
          waitUntil(dialerNode.processor.consensus.hasBlock(id1))
          dialerNode.processor.consensus.canonicalTip.id == id1
          # 2. Upon IBD completion, syncer callback automatically subscribes to block gossip topic
          waitUntil(dialerNode.network.isSubscribed(TestProposalTopic))

        # 3. Subsequent proposals broadcast on blockTopic are received and applied
        let
          b2 = childBlock(b1.header, id1, SlotNumber(2), [])
          id2 = blockId(b2.header)
          p2 = Proposal(header: b2.header, references: default(References), signature: b2.signature)

        check:
          waitUntil((await peers.listener.broadcast(TestProposalTopic, p2)).isOk)
          waitUntil(dialerNode.processor.consensus.hasBlock(id2))
          dialerNode.processor.consensus.canonicalTip.id == id2
      finally:
        await dialerNode.stopTestNode()
        await listenerNode.stopTestNode()
        await peers.dialer.stop()
        await peers.listener.stop()

suite "P2P stack — on-the-wire encoding":
  test "Network Wire Format: payloads on negotiated streams follow Logos Chain wire format spec":
    let
      tx = minimalSignedTx()
      encoded = encodeSignedMantleTx(tx).get
    check encoded.len > 0
    let decoded = bincodeDecodeHashedSignedMantleTx(encoded)
    check encodeSignedMantleTx(decoded).get == encodeSignedMantleTx(tx).get
    check decoded.hash == mantleTxHash(tx.tx).get
    check decoded.opProofs.len == tx.opProofs.len

{.pop.}
