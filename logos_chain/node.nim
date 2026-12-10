# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/cpuinfo,
  chronos, presto, presto/server,
  bearssl/rand,
  metrics, metrics/chronos_httpserver,
  stew/byteutils,
  ./chain/[block_processor, block_proposer, gossip_processor],
  ./[conf, process_state, fork_choice_lifecycle],
  ./consensus/clock,
  ./core/utils,
  ./deployment/deployment_settings,
  ./networking/network,
  ./sync/syncer,
  ./zk/prover

from libp2p/crypto/ed25519/ed25519 import EdPublicKeySize, toBytes
from libp2p/protocols/pubsub/pubsub import ValidationResult
from libp2p/protocols/pubsub/gossipsub import
  TopicParams, init

from std/random import randomize
from taskpools import Taskpool, new, shutdown
from ./ledger/ledger as chainLedger import nil

export
  chronos, presto, server, conf,
  deployment_settings, network, utils, block_processor, gossip_processor

logScope: topics = "logos_nd"

type
  LBNode* = ref object
    network*: LBP2PNode
    config*: LBNodeConf
    eraNetwork*: EraNetworkConfig
    processor*: BlockProcessor
    syncer*: Syncer
    lifecycle*: ForkChoiceLifecycle
    metricsServer*: Opt[MetricsHttpServerRef]
    shutdownEvent*: AsyncEvent
    taskpool*: Taskpool
    prover*: Prover
      ## nil where the native prover libraries do not link (Windows).
    rng*: ref HmacDrbgContext
    leaderKeys*: seq[LeaderKeyPair]

proc init*(
    T: type LBNode,
    rng: ref HmacDrbgContext,
    config: LBNodeConf,
    deploymentSettings: DeploymentSettings,
): Future[Opt[LBNode]] {.async: (raises: [CancelledError]).} =
  var config = config

  if ProcessState.stopIt(notice("Shutting down", reason = it)):
    return Opt.none(LBNode)

  # Doesn't use std/random directly, but dependencies might
  randomize(rng[].generate(int))

  let circuitsDir = string(config.circuitsDir)
  verifyCircuitsVersion(circuitsDir).isOkOr:
    fatal "logos-blockchain-circuits bundle check failed",
      dir = circuitsDir,
      expected = ExpectedCircuitsVersion,
      err = $error,
      hint = "Run scripts/setup-logos-blockchain-circuits.sh"
    return Opt.none(LBNode)

  pol.loadAndInitVk(circuitsDir).isOkOr:
    fatal "PoL verification key install failed",
      path = verificationKeyPath(circuitsDir, Circuit.Pol), err = $error
    return Opt.none(LBNode)

  zksign.loadAndInitVk(circuitsDir).isOkOr:
    fatal "ZkSig verification key install failed",
      path = verificationKeyPath(circuitsDir, Circuit.Signature), err = $error
    return Opt.none(LBNode)

  poc.loadAndInitVk(circuitsDir).isOkOr:
    fatal "PoC verification key install failed",
      path = verificationKeyPath(circuitsDir, Circuit.Poc), err = $error
    return Opt.none(LBNode)

  poq.loadAndInitVk(circuitsDir).isOkOr:
    fatal "PoQ verification key install failed",
      path = verificationKeyPath(circuitsDir, Circuit.Poq), err = $error
    return Opt.none(LBNode)

  let rawLeaderKeys = config.loadLeaderKeys().valueOr:
    fatal "Failed to load leader keys", err = error
    return Opt.none(LBNode)

  let
    chain = Chain.init(deploymentSettings).valueOr:
      fatal "Failed to initialize chain", err = error
      return Opt.none(LBNode)
    genesisBlock = chain.genesisBlock
  block:
    let genesisState = genesisBlock.txs[0]
    var leaderKeyBytes: array[EdPublicKeySize, byte]
    let leaderKeyWritten = toBytes(
      genesisBlock.header.proofOfLeadership.leaderKey, leaderKeyBytes)
    doAssert leaderKeyWritten == EdPublicKeySize,
      "failed to encode genesis PoL leader key"
    info "Initialized chain from deployment settings",
      genesisBlockId = byteutils.toHex(blockId(genesisBlock.header)),
      bedrockVersion = genesisBlock.header.bedrockVersion,
      slot = genesisBlock.header.slot,
      parentBlock = byteutils.toHex(genesisBlock.header.parentBlock),
      bodyRoot = byteutils.toHex(genesisBlock.header.bodyRoot),
      txCount = genesisBlock.txs.len,
      opCount = genesisState.tx.ops.len,
      proofCount = genesisState.opProofs.len,
      polLeaderVoucher =
        byteutils.toHex(genesisBlock.header.proofOfLeadership.leaderVoucher),
      polEntropyContribution =
        byteutils.toHex(genesisBlock.header.proofOfLeadership.entropyContribution),
      polProof = byteutils.toHex(genesisBlock.header.proofOfLeadership.proof),
      polLeaderKey = byteutils.toHex(leaderKeyBytes),
      blockSignature = byteutils.toHex(genesisBlock.signature.data)

  let
    netConfig = networkConfig(config, deploymentSettings)
    netKeys = rng.loadNetKeys(netConfig).valueOr:
      error "Failed to load network key", err = error
      return Opt.none(LBNode)
    network = createLBP2PNode(rng, netConfig, netKeys).valueOr:
      error "Failed to initialize node", err = error
      return Opt.none(LBNode)
    processor = BlockProcessor.new(chain)
    lifecycle = ForkChoiceLifecycle.init(
      processor,
      string(config.dataDir),
      explicitBootstrap = config.bootstrap,
    )
    nodeSyncer = Syncer.init(
      network.switch,
      processor,
      netConfig.era.chainSyncProtocol,
      peerProvider = proc(): seq[PeerId] = network.connectedPeerIds(),
    )

  info "Syncer configured at node startup",
    chainSyncProtocol = netConfig.era.chainSyncProtocol,
    genesisBlockId = blockId(genesisBlock.header)

  # Created last so every earlier failure path has nothing to release.
  let numThreads =
    if config.numThreads == ThreadCount(0):
      max(minThreadCount, min(countProcessors(), maxThreadCount))
    else:
      int(config.numThreads)
  var taskpool =
    try:
      Taskpool.new(numThreads = numThreads)
    except CatchableError as exc:
      fatal "Failed to create taskpool", err = exc.msg
      return Opt.none(LBNode)
  info "Threadpool started", numThreads

  let zkProver = Prover.new(circuitsDir, taskpool).valueOr:
    when defined(windows):
      warn "Proof generation unavailable on this platform; verification only",
        dir = circuitsDir, err = $error
      Prover(nil)
    else:
      fatal "Failed to initialize the Groth16 prover", dir = circuitsDir, err = $error
      taskpool.shutdown()
      return Opt.none(LBNode)

  ok LBNode(
    network: network,
    config: config,
    eraNetwork: netConfig.era,
    processor: processor,
    syncer: nodeSyncer,
    lifecycle: lifecycle,
    shutdownEvent: newAsyncEvent(),
    taskpool: taskpool,
    prover: zkProver,
    rng: rng,
    leaderKeys: toLeaderKeyPairs(rawLeaderKeys))

when defined(windows):
  from winservice import reportServiceStatusSuccess

proc onSlotStart(
    node: LBNode, slot: SlotNumber): Future[void] {.async: (raises: [CancelledError]).} =
  when defined(windows):
    if node.config.runAsService:
      reportServiceStatusSuccess()

  # Spec: [Cryptarchia Bootstrapping & Synchronization - Proposing New Blocks]
  # A node can start proposing blocks only after the Prolonged Bootstrap Period
  # is complete and the fork choice rule has transitioned to Online:
  if not node.lifecycle.canProposeBlocks:
    trace "Skipping block proposal during bootstrap period", slot
    return

  let proposed = (await tryProposeBlock(
    node.processor, node.prover, node.rng, node.leaderKeys, slot)).valueOr:
      return

  let
    id = blockId(proposed.proposal.header)
    admitted = admitProposal(proposed.proposal, node.processor.mempool).valueOr:
      warn "Locally proposed block failed admission",
        slot, blockId = byteutils.toHex(id), err = $error
      return

  (await node.processor.addProposalBlock(admitted, id)).isOkOr:
    warn "Locally proposed block rejected by BlockProcessor",
      slot, blockId = byteutils.toHex(id), err = $error
    return

  # TODO(#296): Persist `(proposed.voucher, leaderVoucher)` for LeaderClaim reward claiming.
  info "Proposed and applied block",
    slot,
    blockId = byteutils.toHex(id),
    txCount = proposed.proposal.references.len,
    voucher = byteutils.toHex(encodeFieldElement(proposed.voucher)),
    voucherCm = byteutils.toHex(proposed.proposal.header.proofOfLeadership.leaderVoucher)

  (await node.network.broadcast(node.eraNetwork.proposalTopic, proposed.proposal)).isOkOr:
    warn "Failed to broadcast proposed block",
      slot, blockId = byteutils.toHex(id), err = error

func slotStartTime(eras: EraSchedule, slot: SlotNumber): uint64 =
  let n = eras.era_of_slot(slot)
  eras.start_time_of_era(n) +
    (slot - eras.first_slot_of_era(n)) * eras.slot_length(n)

proc runSlotLoop(node: LBNode): Future[void] {.async: (raises: [CancelledError]).} =
  info "Scheduling first slot action"
  template eras: EraSchedule = chainLedger.config(node.processor.ledger).eras
  var lastAttemptedSlot = Opt.none(SlotNumber)

  while true:
    let
      nowSec = nowWallclockSeconds()
      currentSlot = eras.slot_of_time(nowSec).valueOr:
        await sleepAsync(chronos.seconds(int64(eras.start_time_of_era(0) - nowSec)))
        continue
    if lastAttemptedSlot.isNone or currentSlot > lastAttemptedSlot.get:
      lastAttemptedSlot = Opt.some(currentSlot)
      await onSlotStart(node, currentSlot)

    let
      afterSec = nowWallclockSeconds()
      afterSlot = eras.slot_of_time(afterSec).valueOr:
        await sleepAsync(chronos.seconds(int64(eras.start_time_of_era(0) - afterSec)))
        continue
      nextSlotTime = slotStartTime(eras, afterSlot + 1)
      waitSec = if nextSlotTime > afterSec: int64(nextSlotTime - afterSec) else: 1'i64
    await sleepAsync(chronos.seconds(waitSec))

proc onSecond(node: LBNode, time: Moment) =
  # Nim GC metrics (for the main thread)
  updateThreadMetrics()

proc runOnSecondLoop(node: LBNode): Future[void] {.async: (raises: [CancelledError]).} =
  const
    sleepTime = chronos.seconds(1)
  while true:
    let start = chronos.now(chronos.Moment)
    await chronos.sleepAsync(sleepTime)
    let
      afterSleep = chronos.now(chronos.Moment)
      sleepTime = afterSleep - start
    node.onSecond(start)
    let
      finished = chronos.now(chronos.Moment)
      processingTime = finished - afterSleep
    trace "onSecond task completed", sleepTime, processingTime

proc installMessageValidators(node: LBNode) =
  # The deployment settings validation rejects an empty topic.
  let
    blockTopic = node.eraNetwork.proposalTopic
    mempoolTopic = node.eraNetwork.mempoolTopic
  node.network.addValidator(blockTopic) do (
      proposal: Proposal, src: PeerId
  ) -> ValidationResult:
    node.processor.processProposal(proposal, src)

  node.network.addValidator(mempoolTopic) do (
      htx: HashedSignedMantleTx, src: PeerId
  ) -> ValidationResult:
    node.processor.processTx(htx, src)
  node.network.subscribe(mempoolTopic, TopicParams.init())
  debug "Subscribed to mempool gossip topic", topic = mempoolTopic

proc subscribeBlockTopic(node: LBNode) =
  let blockTopic = node.eraNetwork.proposalTopic
  node.network.subscribe(blockTopic, TopicParams.init())
  debug "Subscribed to block gossip topic", topic = blockTopic

proc stop(node: LBNode) {.async: (raises: []).} =
  await node.processor.stop()
  if node.syncer != nil:
    await node.syncer.stop()
  await node.lifecycle.stop()
  try:
    await node.network.stop()
  except CancelledError as exc:
    warn "Couldn't stop network", msg = exc.msg

  await node.metricsServer.stopMetricsServer()

  # Drain in-flight tasks before the prover frees the buffers they read.
  node.taskpool.shutdown()
  if node.prover != nil:
    node.prover.close()

proc initializeNetworking*(node: LBNode) {.async: (raises: [CancelledError]).} =
  node.installMessageValidators()

  info "Listening to incoming network requests"
  await node.network.startListening()

  await node.network.start()
  if node.syncer != nil:
    let
      onIbdComplete: OnIbdComplete = proc() =
        node.syncer.startOrphanSync()
        node.subscribeBlockTopic()
        node.lifecycle.onIbdComplete()
      onIbdFailure: OnIbdFailure = proc(reason: string) =
        ProcessState.scheduleStop(cstring(reason))

    if node.network.bootstrapPeerIds.len > 0:
      debug "Waiting for bootstrap peer readiness before starting syncer",
        timeout = node.network.bootstrapTimeout
      let syncPeers = await node.network.waitForBootstrapPeers()
      if syncPeers.len == 0:
        fatal "Initial block download failed: no configured bootstrap peer reached within timeout",
          timeout = node.network.bootstrapTimeout
        ProcessState.scheduleStop("Bootstrap peer connection timeout")
        return
      node.syncer.start(
        onIbdComplete,
        onIbdFailure,
        proc(): seq[PeerId] = node.network.connectedBootstrapPeerIds(),
      )
    else:
      node.syncer.start(onIbdComplete, onIbdFailure)
  else:
    node.subscribeBlockTopic()
    node.lifecycle.onIbdComplete()
type StopFuture = Future[void].Raising([CancelledError])

proc run*(node: LBNode, stopper: StopFuture) {.raises: [CatchableError].} =
  ## Caller is responsible for installing REST handlers and starting the
  ## REST server before calling `run`.
  node.processor.start()
  node.lifecycle.start()
  waitFor node.initializeNetworking()

  ProcessState.notifyRunning()
  if ProcessState.stopIt(notice("Shutting down during startup", reason = it)):
    waitFor node.stop()
    return

  let loopFuts = [
    runSlotLoop(node),
    runOnSecondLoop(node),
  ]

  try:
    while true:
      if (let reason = ProcessState.stopping(); reason.isSome()):
        notice "Shutting down", reason = reason[]
        break
      if stopper != nil and stopper.finished():
        break

      chronos.poll()
  finally:
    # time to say goodbye
    waitFor cancelAndWait(loopFuts)
    waitFor node.stop()

{.pop.}
