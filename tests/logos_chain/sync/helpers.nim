# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://opensource.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to these terms.

{.push raises: [], gcsafe.}

import
  std/sequtils,
  bincode,
  libp2p/switch,
  stew/byteutils as byteutils,
  ../../testutil,
  ../../db/mem_kvstore,
  ../../ledger/sdp/test_helpers,
  ../../../logos_chain/chain/[chain, block_processor, recovery],
  ../../../logos_chain/core/types,
  ../../../logos_chain/db/kvstore,
  ../../../logos_chain/ledger/ledger,
  ../../../logos_chain/sync/[framing, types, sync_server, syncer]
from ../../../logos_chain/core/mantle/primitives import SlotNumber
from ../../../logos_chain/core/era/schedule import epochSchedule
from ../../../logos_chain/consensus/clock import WallclockFn, WallclockSeconds
from ../../ledger/test_helpers import testLedgerConfig, testGenesisLedgerState

const testChainSyncProtocol* = "/logos-blockchain-testnet-v0.1.2/chainsync/1.0.0"

proc testWallclock(): WallclockSeconds = 500

proc initTestChain*(
    genesis: ValidBlock,
    securityParam: uint64 = DefaultSecurityParam,
    densitySlotWindow: uint64 =
      testLedgerConfig.eras.epochSchedule(0).basePeriodLength div 4,
    verifier: LeaderProofVerifier = mockVerifyLeaderProof,
    uncleWindowSlots: uint64 = testLedgerConfig.uncleWindowSlots,
    kv: KvStore = memKvStore(),
    zkSigVerifier: ZkSigVerifier = verifyZkSig,
    wallclock: WallclockFn = testWallclock,
): Chain =
  ## Chain over the genesis block's ledger state (epochs seeded under
  ## `testLedgerConfig`). The test schedule starts at time 0, and a slot is 1
  ## second, so the default wallclock is at slot 500.
  # Only the uncle window varies. The genesis state does not depend on it,
  # so the cached genesis state stays valid.
  var config = testLedgerConfig
  config.uncleWindowSlots = uncleWindowSlots
  let
    gid = blockId(genesis.header)
    state =
      if gid == blockId(testGenesisBlock().header):
        testGenesisLedgerState()
      else:
        let validTx = mkValidGenesisTx(genesis.txs[0].hashed)
        LedgerState.fromGenesis(
            validTx, gid, default(FieldElement), testSdpRegistry(),
            config).valueOr:
          raiseAssert "initTestChain: genesis state: " & $error
  Chain.init(
    ChainDb.open(kv, gid).expect("initTestChain: the store opens"),
    genesis,
    Ledger[BlockId].init(
      gid, state, config, verifier, zkSigVerifier = zkSigVerifier),
    densitySlotWindow = densitySlotWindow,
    securityParam = securityParam,
    wallclock = wallclock)

func neverStop*(): bool = false

proc restoredChain*(
    genesis: ValidBlock, kv: KvStore,
    securityParam: uint64 = DefaultSecurityParam,
    wallclock: WallclockFn = testWallclock,
): Chain =
  ## A chain that did the start-up replay on `kv`.
  var chain = initTestChain(
    genesis, securityParam = securityParam, kv = kv, wallclock = wallclock)
  doAssert chain.restore(neverStop).isOk
  chain

proc chargeNoFees*(chain: var Chain) =
  # A test transaction has no inputs, so it can pay no fee. The genesis state
  # is not in the store. Thus each chain over the store gets the same change.
  let gid = blockId(chain.genesisBlock.header)
  var state = chain.ledger.state(gid).expect("genesis state")
  state.feeMarket.executionBaseFee = 0
  state.feeMarket.storageGasPrice = 0
  chain.ledger.commitUpdate(gid, state)

proc startTestProcessor(chain: Chain): BlockProcessor =
  let bp = BlockProcessor.new(chain)
  bp.start()
  bp

proc mountTestServer*(
    sw: Switch, chain: Chain, protocol = testChainSyncProtocol,
    requestReadTimeout = RequestReadTimeout,
) {.raises: [LPError].} =
  ## Syncer that only serves. Its processor loop does not run.
  let syncer = Syncer.init(sw, BlockProcessor.new(chain), protocol, nil)
  mountCryptarchiaSyncHandler(syncer, requestReadTimeout)

template withProcessor*(chain: Chain, body: untyped) =
  ## Running processor over `chain`, stopped after `body`.
  let bp {.inject.} = startTestProcessor(chain)
  try:
    body
  finally:
    await bp.stop()

template withClientSyncerOn*(
    sw: Switch, clientChain: Chain, peerProvider: PeerProvider, body: untyped
) =
  ## Client syncer on the caller's switch, stopped with its processor after `body`.
  let
    bp = BlockProcessor.new(clientChain)
    clientSyncer {.inject.} =
      Syncer.init(sw, bp, testChainSyncProtocol, peerProvider)
  bp.start()
  clientSyncer.startOrphanSync()
  try:
    body
  finally:
    await bp.stop()
    await clientSyncer.stop()

template withSwitches*(body: untyped) =
  ## Scope that tracks switches started via `startSwitch()` and stops them concurrently.
  var switches: seq[Switch]
  template startSwitch(): Switch {.inject.} =
    let sw = await startQuicTestSwitch()
    switches.add(sw)
    sw
  try:
    body
  finally:
    await allFutures(switches.mapIt(it.stop()))

template withSyncPair*(serverChain, clientChain: Chain, body: untyped) =
  ## A serving switch and a connected client syncer, stopped after `body`.
  withSwitches:
    let
      server {.inject.} = startSwitch()
      client {.inject.} = startSwitch()
    mountTestServer(server, serverChain)
    withClientSyncerOn(
      client,
      clientChain,
      proc(): seq[PeerId] = @[server.peerInfo.peerId],
    ):
      await client.connect(server.peerInfo.peerId, server.peerInfo.addrs, forceDial = true)
      body

proc seedValidBlock*(chain: Chain, blk: ValidBlock): bool =
  let id = blockId(blk.header)
  if not chain.consensus.addHeaderAndTryUpdateTip(blk.header, id):
    return false
  var w: ChainWrite
  w.putBlock(id, blk, chain.consensus.blockHeight(id).expect("height of an added block"))
  chain.db.commit(w, chain.consensus.canonicalTip.id, chain.consensus.latestImmutable.id)
  true

proc extendChainAfterGenesis*(
    chain: Chain, extraBlocks: int, startSlot = 1,
): BlockId =
  ## Add ``extraBlocks`` descendants on top of ``chain.genesisBlock``; return the tip id.
  var
    parentHdr = chain.genesisBlock.header
    parentId = blockId(parentHdr)
  for slot in startSlot ..< startSlot + extraBlocks:
    let blk = childValidBlock(parentHdr, parentId, SlotNumber(slot.uint64), [])
    check seedValidBlock(chain, blk)
    parentHdr = blk.header
    parentId = blockId(blk.header)
  parentId

func exampleGetTipFixture*(): BlockInfo =
  BlockInfo(id: exampleBlockId(0xAB'u8), slot: SlotNumber(12_345'u64),
      height: 999'u64)

proc exampleSerializedGetTipResponseTipWire*(): Opt[seq[byte]] =
  let resp = GetTipResponse(kind: gtrTip, tip: exampleGetTipFixture())
  try:
    let wire = encode(resp, cryptarchiaSyncBincodeConfig)
    if wire.len == 0:
      Opt.none(seq[byte])
    else:
      Opt.some(wire)
  except BincodeError:
    fail getCurrentExceptionMsg()

proc exampleSerializedGetTipResponseFailureWire*(
    failureUtf8: string,
): Opt[seq[byte]] =
  let resp = GetTipResponse(kind: gtrFailure, failureMessage: failureUtf8)
  try:
    let wire = encode(resp, cryptarchiaSyncBincodeConfig)
    if wire.len == 0:
      Opt.none(seq[byte])
    else:
      Opt.some(wire)
  except BincodeError:
    fail getCurrentExceptionMsg()

func downloadBlocksRequestEqual*(a, b: DownloadBlocksRequest): bool =
  a.targetBlock == b.targetBlock and
  a.knownBlocks.localTip == b.knownBlocks.localTip and
  a.knownBlocks.latestImmutableBlock == b.knownBlocks.latestImmutableBlock and
  a.knownBlocks.additionalBlocks == b.knownBlocks.additionalBlocks

func downloadBlocksResponseEqual*(a, b: DownloadBlocksResponse): bool =
  if a.kind != b.kind:
    return false
  case a.kind
  of dbrBlock:
    a.downloadedBlock == b.downloadedBlock
  of dbrNoMoreBlocks:
    true
  of dbrFailure:
    let
      ra = a.blocksUnavailableReason
      rb = b.blocksUnavailableReason
    if ra.kind != rb.kind:
      return false
    case ra.kind
    of burBlockNotFound:
      ra.headerId == rb.headerId
    of burStartBlockNotFound:
      true
    of burUnknown:
      ra.message == rb.message

proc u32LengthPrefixedHex*(inner: seq[byte]): string =
  try:
    byteutils.toHex(addPrefixLengthToPayload(inner))
  except BincodeError as exc:
    fail exc.msg

{.pop.}
