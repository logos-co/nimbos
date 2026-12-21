# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Chain initialization: load deployment settings, build genesis block, seed ledger state.

{.push raises: [], gcsafe.}

import
  chronicles,
  results,
  stint,
  ../core/types,
  ../consensus/[clock, consensus_state],
  ../db/kvstore,
  ../deployment/deployment_settings,
  ../ledger/[ledger, stake_inference],
  ../mempool,
  ./[block_validation, chain_db, genesis, orphan_pool, proposal, uncle_validation]

export types, genesis, chain_db, mempool, block_validation, orphan_pool, proposal,
  uncle_validation, consensus_state
export ledger except config

const DefaultSecurityParam*: uint64 = 1'u64

type
  Chain* = object
    genesisBlock*: ValidBlock
    db*: ChainDb
    consensus*: ConsensusState
    ledger*: Ledger[BlockId]
    mempool*: Mempool
    slotConfig*: SlotConfig
    orphanPool*: OrphanPool

  BlockApplyErrorKind* {.pure.} = enum
    AlreadyApplied
    AlreadyRejected
    InFlight
    FutureSlot
    InvalidStructure
    UnviableFork
    InvalidAncestor
    LedgerRejected
    StatelessTxRejected
    OrphanBuffered
    OrphanAlreadyBuffered
    UncleRejected

  BlockApplyError* = object
    case kind*: BlockApplyErrorKind
    of BlockApplyErrorKind.LedgerRejected:
      ledgerError: LedgerError
    of BlockApplyErrorKind.StatelessTxRejected:
      statelessError*: StatelessLedgerError
    of BlockApplyErrorKind.UncleRejected:
      uncleError*: UncleError
    else:
      discard

func `$`*(e: BlockApplyError): string =
  case e.kind
  of BlockApplyErrorKind.LedgerRejected: "ledger: " & $e.ledgerError
  of BlockApplyErrorKind.StatelessTxRejected: "stateless tx: " & $e.statelessError
  of BlockApplyErrorKind.UncleRejected: "uncle: " & $e.uncleError
  else: $e.kind

func isRecoverable*(kind: BlockApplyErrorKind): bool =
  ## True when the same block may still apply later without any change to it.
  case kind
  of BlockApplyErrorKind.AlreadyApplied, BlockApplyErrorKind.InFlight,
      BlockApplyErrorKind.FutureSlot, BlockApplyErrorKind.OrphanBuffered,
      BlockApplyErrorKind.OrphanAlreadyBuffered:
    true
  of BlockApplyErrorKind.InvalidStructure, BlockApplyErrorKind.UnviableFork,
      BlockApplyErrorKind.AlreadyRejected, BlockApplyErrorKind.InvalidAncestor,
      BlockApplyErrorKind.LedgerRejected, BlockApplyErrorKind.StatelessTxRejected,
      BlockApplyErrorKind.UncleRejected:
    false

func ledgerConfig*(settings: DeploymentSettings): LedgerConfig =
  ## Epoch-machinery configuration from validated deployment settings
  ## (schedule arithmetic requires positive `security_param`, phases, `f`).
  let
    c = settings.cryptarchia
    reward = c.powReward
    # Each supported `f` is 1 / den. So N_b is the phase sum times
    # `security_param`, which is 3 or more, and the reward divisor is not zero.
    expectedBlocksPerEpoch = c.expectedBlocksPerEpoch
  LedgerConfig(
    epochSchedule: c.epochSchedule,
    slotActivationCoeff: c.slotActivationCoeff,
    learningRateFixed: fixedPoint(c.learningRate),
    faucetPk: Opt.some(c.genesisState.faucetZkPublicKey),
    uncleWindowSlots:
      slotsForBlocks(uint64(c.uncleReferenceWindowInBlock), c.slotActivationCoeff),
    pow: PowRewardConfig(
      genesisPool: reward.genesisPool,
      rateNum: reward.rateNum,
      # Config load guarantees that the product fits 128 bits.
      rateDenominator: reward.rateDen.u128 * reward.targetClaimsPerBlock.u128 *
        expectedBlocksPerEpoch.u128,
      powShare: reward.powShare,
      shareDen: reward.shareDen,
      rewardTargetCap: reward.rewardTargetCap,
      rewardTargetFloor: stuint(reward.rewardTargetFloor, 512),
      emaSmoothingFactor: stuint(reward.emaSmoothingFactor, 512),
      emaSmoothingPrecision: stuint(reward.emaSmoothingPrecision, 512),
      targetClaimsPerBlock: stuint(reward.targetClaimsPerBlock, 512),
      window: reward.slotWindow))

func init*(
    T: type Chain,
    db: ChainDb,
    genesisBlock: ValidBlock,
    ledger: Ledger[BlockId],
    slotConfig: SlotConfig,
    densitySlotWindow: uint64,
    securityParam: uint64 = DefaultSecurityParam,
): T =
  let secParam = max(securityParam, DefaultSecurityParam)
  T(
    genesisBlock: genesisBlock,
    db: db,
    consensus: ConsensusState.init(
      genesisHeader = genesisBlock.header,
      securityParam = secParam,
      densitySlotWindow = densitySlotWindow,
      forkChoiceRule = ForkChoiceRule.Bootstrap,
    ),
    ledger: ledger,
    mempool: Mempool.init(maxMempoolCapacity(secParam)),
    slotConfig: slotConfig,
    orphanPool: OrphanPool(),
  )

proc init*(
    T: type Chain,
    kv: KvStore,
    settings: DeploymentSettings,
    leaderProofVerifier: LeaderProofVerifier = verifyLeaderProof,
    poqVerifier: ProofOfQuotaVerifier = verifyProofOfQuota,
): Result[T, string] =
  let
    validGenesisTx = settings.cryptarchia.genesisState.validGenesisTx
    param = cryptarchiaParameter(validGenesisTx).valueOr:
      return err("chain: " & $error)
    genesisBlock = createGenesisBlock(validGenesisTx)
  # A stale body_root in the settings file must fail at start-up, not later.
  if genesisBlock.header != settings.cryptarchia.genesisState.header:
    return err(
      "chain: genesis header in deployment settings does not match the genesis transaction")
  let
    cfg = ledgerConfig(settings)
    sdp = SdpRegistry.init(
      settings.cryptarchia.sdpConfig,
      blendRewardsParams(settings, cfg.epochSchedule.epochLength))
    genesisState = LedgerState.fromGenesis(
        validGenesisTx, blockId(genesisBlock.header), param.epochNonce, sdp,
        cfg).valueOr:
      return err("chain: failed to build the genesis state: " & $error)
    db = ChainDb.open(kv, blockId(genesisBlock.header)).valueOr:
      return err("chain: " & error)
  ok(T.init(
    db,
    genesisBlock,
    Ledger[BlockId].init(
      blockId(genesisBlock.header), genesisState, cfg, leaderProofVerifier,
      poqVerifier),
    SlotConfig(
      genesisTime: param.genesisTime,
      slotDurationSeconds: uint64(settings.time.slotDuration.seconds)),
    securityParam = uint64(settings.cryptarchia.securityParam),
    densitySlotWindow = cfg.epochSchedule.basePeriodLength div 4))

proc currentWallclockSlot*(chain: Chain): SlotNumber =
  ## Slot containing the current system time.
  wallclockSlot(nowWallclockSeconds(), chain.slotConfig)

proc readdBranchTxs(chain: var Chain, fromId, toId: BlockId) =
  # TODO: In Bootstrap mode, reorganizations can span deep forks (potentially back to genesis /
  # hundreds of thousands of blocks). Walking and re-adding transactions across arbitrarily deep
  # abandoned branches can flood the mempool with stale or expired transactions and cause massive
  # CPU and memory spikes. Bound transaction re-addition during deep bootstrap reorgs (e.g. only
  # restore transactions within the last k blocks from oldTip, or skip when reorg depth exceeds k).
  let nowSlot = chain.currentWallclockSlot()
  var curr = fromId
  while not curr.isZero and curr != toId:
    let b = chain.db.getBlock(curr).valueOr:
      warn "Missing block during reorg transaction re-addition",
          missingBlockId = curr, toId = toId
      break
    for vtx in b.txs:
      discard chain.mempool.add(vtx, nowSlot)
    curr = header(b).parentBlock

proc removeBranchTxs(
    chain: var Chain, fromId, toId: BlockId, newBlk: ValidBlock, newId: BlockId
) =
  var curr = fromId
  while not curr.isZero and curr != toId:
    # The new block is not in the store until the batch of its apply commits.
    let b =
      if curr == newId:
        newBlk
      else:
        chain.db.getBlock(curr).valueOr:
          warn "Missing block during reorg transaction removal",
            missingBlockId = curr, toId = toId
          break
    chain.mempool.pruneTxs(b.txs)
    curr = header(b).parentBlock

func pruneStatesBeforeLib(chain: var Chain, newLibId, oldLibId: BlockId) =
  ## Prunes canonical ledger states strictly older than the new immutable block (LIB).
  ## The state at `newLibId` is retained as the finalized base anchor.
  var curr = chain.consensus.parentOf(newLibId).valueOr:
    return
  while true:
    chain.ledger.pruneStateAt(curr)
    if curr == oldLibId:
      break
    curr = chain.consensus.parentOf(curr).valueOr:
      break

proc updateLibAndPrune(chain: var Chain, w: var ChainWrite) =
  let
    oldLibId = chain.consensus.latestImmutable.id
    prunedBlockIds = chain.consensus.tryUpdateLib()
  for prunedId in prunedBlockIds:
    w.delBlock(prunedId)
    chain.ledger.pruneStateAt(prunedId)
  let newLibId = chain.consensus.latestImmutable.id
  if newLibId != oldLibId:
    chain.pruneStatesBeforeLib(newLibId, oldLibId)
    chain.orphanPool.pruneIncompatibleWithImmutable(chain.consensus)

proc switchToOnline*(chain: var Chain) =
  ## Transitions the chain from Bootstrap to Online fork choice rule.
  ## Once online, LIB advancement becomes active and canonical states older than LIB are pruned.
  if chain.consensus.forkChoiceRule == ForkChoiceRule.Online:
    return
  chain.consensus.switchToOnline()
  # Advances the LIB that the Bootstrap rule held. The start-up replay restores
  # the stored LIB, so this is an O(1) no-op on a restart in the grace period
  # (`immHeight == oldImmHeight`).
  var w: ChainWrite
  chain.updateLibAndPrune(w)
  chain.db.commit(w, chain.consensus.canonicalTip.id, chain.consensus.latestImmutable.id)

proc handleTipChange(
    chain: var Chain,
    oldTip, newTip: BlockId,
    newBlk: ValidBlock,
    newId: BlockId,
    w: var ChainWrite,
) =
  if newTip == oldTip:
    return
  # Active tip advanced: handles both normal block extensions (lcaId == oldTip)
  # and multi-block fork reorganizations (lcaId == common ancestor).
  let (lcaId, _) = chain.consensus.lcaBlockIdAndHeight(
    oldTip, newTip
  ).expect("LCA must exist between active tree tips")
  # 1. readd before remove: if a transaction exists in both branches, readding first allows removing it next.
  # 2. tryUpdateLib after mempool reorg: ensures fork pruning does not delete orphaned blocks before transactions are restored.
  # 3. Prune fork states and canonical states older than the new immutable block (retaining latestImmutable.id as anchor).
  chain.readdBranchTxs(oldTip, lcaId)
  chain.removeBranchTxs(newTip, lcaId, newBlk, newId)
  # TODO: In Bootstrap mode, LIB advancement and state pruning are suspended to allow
  # deep fork reorganizations per Ouroboros Genesis. To prevent unbounded memory growth
  # during Initial Block Download and the 24h prolonged bootstrap period:
  # 1. Maintain full ledger states only within a recent sliding window (e.g. k blocks)
  #    and for unfinalized forks.
  # 2. Beyond that window, store sparse periodic checkpoints (e.g. once per epoch)
  #    and prune intermediate states with pruneStateAt.
  # 3. On parent state lookup miss during deep fork evaluation, replay already-validated
  #    blocks from the nearest checkpoint without re-verifying proofs.
  if chain.consensus.forkChoiceRule == ForkChoiceRule.Online:
    chain.updateLibAndPrune(w)

func toBlockApplyError*(err: BlockValidationError): BlockApplyError =
  case err.kind
  of BlockValidationErrorKind.InvalidBlockStructure:
    BlockApplyError(kind: InvalidStructure)
  of BlockValidationErrorKind.UnviableFork:
    BlockApplyError(kind: UnviableFork)
  of BlockValidationErrorKind.HeaderRejected,
      BlockValidationErrorKind.TransactionsRejected:
    BlockApplyError(kind: LedgerRejected, ledgerError: err.ledgerError)
  of BlockValidationErrorKind.StatelessTxRejected:
    BlockApplyError(kind: StatelessTxRejected, statelessError: err.statelessError)

proc checkViability(
    chain: Chain, hdr: Header, curSlot: SlotNumber
): Result[BlockId, BlockApplyError] =
  let id = blockId(hdr)
  # The tree keeps applied blocks whose states were pruned below the LIB.
  if chain.consensus.hasBlock(id):
    return err(BlockApplyError(kind: AlreadyApplied))
  if chain.orphanPool.isRejected(id):
    return err(BlockApplyError(kind: AlreadyRejected))
  if chain.orphanPool.isRejected(hdr.parentBlock):
    chain.orphanPool.reject(id)
    return err(BlockApplyError(kind: InvalidAncestor))
  if chain.orphanPool.hasOrphan(id):
    return err(BlockApplyError(kind: OrphanAlreadyBuffered))
  # Slots increase along a chain, so a block at or before the LIB slot cannot
  # descend from the LIB. Holds without the parent, which pruning may remove.
  if hdr.slot <= chain.consensus.latestImmutable.slot:
    chain.orphanPool.reject(id)
    return err(BlockApplyError(kind: UnviableFork))
  if hdr.slot > curSlot:
    return err(BlockApplyError(kind: FutureSlot))
  ok(id)

func shouldRemember(err: LedgerError): bool =
  ## `BlockId` commits to `tx.ops` via `bodyRoot`, not `tx.opProofs`.
  ## A peer can tamper with `opProofs` on a valid block to trigger proof or
  ## fee-overflow errors (`mandatory_fees` sizes `opProofs` before `tryApplyTx`
  ## checks them), and local verifier/config wiring errors say nothing about
  ## the block itself, so don't blacklist `BlockId` on those. Every other error
  ## comes from `tx.ops` or parent state, which `BlockId` does commit to.
  case err
  of LedgerError.PermanentInvalidTxProof,
      LedgerError.InvalidTxProof,
      LedgerError.ThresholdUnmet,
      LedgerError.GasOverflow,
      LedgerError.VerifierNotInitialised,
      LedgerError.UnsupportedLotteryF:
    false
  of LedgerError.ParentNotFound,
      LedgerError.InvalidNote,
      LedgerError.ServiceNote,
      LedgerError.InvalidProofOfLeadership,
      LedgerError.BalanceOutOfRange,
      LedgerError.UnsupportedOp,
      LedgerError.InsufficientBalance,
      LedgerError.TooMuchExecutionGas,
      LedgerError.DuplicateDeclaration,
      LedgerError.DuplicateProviderId,
      LedgerError.ServiceNoteNotFound,
      LedgerError.InsufficientStake,
      LedgerError.NoteAlreadyUsedForService,
      LedgerError.MissingServiceParameters,
      LedgerError.DeclarationNotFound,
      LedgerError.AlreadyWithdrawn,
      LedgerError.InvalidNonce,
      LedgerError.DeclarationNotInServiceNote,
      LedgerError.TargetEpochNotSet,
      LedgerError.InvalidEpoch,
      LedgerError.UnknownProvider,
      LedgerError.HammingDistanceTooLarge,
      LedgerError.DuplicateActiveMessage,
      LedgerError.ChannelNotFound,
      LedgerError.InvalidParent,
      LedgerError.UnauthorizedSigner,
      LedgerError.ChannelNoteSpend,
      LedgerError.AlreadyChannelNote,
      LedgerError.NotAChannelNote,
      LedgerError.UnbalancedTransfer,
      LedgerError.DuplicatedVoucherNullifier,
      LedgerError.RewardsRootMismatch,
      LedgerError.InvalidSlot,
      LedgerError.TotalStakeOverflow,
      LedgerError.PowRewardUnavailable,
      LedgerError.PowBlockOutsideWindow,
      LedgerError.PowEpochNonceMismatch,
      LedgerError.PowTicketAboveTarget,
      LedgerError.PowTicketClaimed:
    true

func shouldRemember(err: StatelessLedgerError): bool =
  ## Same `BlockId` rule for stateless tx checks: `InvalidProof` touches
  ## `tx.opProofs` and `VerifierNotInitialised` is local VK state; all other
  ## variants inspect `tx.ops`, which `BlockId` commits to.
  case err
  of StatelessLedgerError.InvalidProof,
      StatelessLedgerError.VerifierNotInitialised:
    false
  of StatelessLedgerError.DoubleSpend,
      StatelessLedgerError.ZeroValueNote,
      StatelessLedgerError.UnsupportedOp,
      StatelessLedgerError.EmptyLocators,
      StatelessLedgerError.TooManyLocators,
      StatelessLedgerError.InvalidLocator,
      StatelessLedgerError.InvalidChannelConfig,
      StatelessLedgerError.EmptyInputs,
      StatelessLedgerError.GenesisShape,
      StatelessLedgerError.GenesisInscription,
      StatelessLedgerError.GenesisInputs,
      StatelessLedgerError.TooManyOps,
      StatelessLedgerError.TooManyOutputs,
      StatelessLedgerError.OperationDataExceeded:
    true

proc rejectOrPrune(pool: OrphanPool, id: BlockId, remember: bool) =
  if remember:
    pool.reject(id)
  else:
    pool.pruneSubtree(id)

proc applyValidBlock(
    chain: var Chain,
    validBlk: ValidBlock,
    headerState: LedgerState,
    id: BlockId,
    curSlot: SlotNumber,
): Result[void, BlockApplyError] =
  let
    preparedState = prepareBlockUpdate(validBlk, chain.ledger, headerState).valueOr:
      chain.orphanPool.rejectOrPrune(id, shouldRemember(error.ledgerError))
      return err(BlockApplyError(kind: LedgerRejected, ledgerError: error.ledgerError))
    oldTip = chain.consensus.canonicalTip.id

  if not chain.consensus.addHeaderAndTryUpdateTip(validBlk.header, id):
    chain.orphanPool.reject(id)
    return err(BlockApplyError(kind: UnviableFork))
  let height = chain.consensus.blockHeight(id).valueOr:
    raiseAssert "Chain invariant violated: the tree does not have the block that it accepted"
  chain.ledger.commitUpdate(id, preparedState)
  let newTip = chain.consensus.canonicalTip.id
  # The block, its summary, the head and the deletes of the pruned fork blocks
  # go to the store in one batch. The reorg walks read the old branch before
  # the batch commits. No `await` and no early return is between the tree
  # change and the commit, so the store never has a part of a block apply.
  var w: ChainWrite
  chain.handleTipChange(oldTip, newTip, validBlk, id, w)
  w.putBlock(id, validBlk, height)
  chain.db.commit(w, newTip, chain.consensus.latestImmutable.id)
  chain.mempool.pruneExpiredTxs(curSlot)
  ok()

proc applyAdmittedBlock(
    chain: var Chain,
    admittedBlk: AdmittedBlock,
    id: BlockId,
    curSlot: SlotNumber,
): Result[void, BlockApplyError] =
  # PoL, then uncles, then transactions, as in steps 2, 3 and 6 of Block
  # Proposal Validation. A synced block has no order rule, so it uses the same
  # order. The order does not change whether the block is accepted. A sender
  # without stake fails at one proof check, before the up to `MaxUncles` uncle
  # signature and proof checks. A bad uncle fails before the transaction
  # checks, whose cost grows with the block.
  let headerState = validatePol(admittedBlk, chain.ledger).valueOr:
    chain.orphanPool.rejectOrPrune(id, shouldRemember(error.ledgerError))
    return err(toBlockApplyError(error))
  validateUncles(admittedBlk, chain.consensus, chain.ledger).isOkOr:
    chain.orphanPool.reject(id)
    return err(BlockApplyError(kind: UncleRejected, uncleError: error))
  let validBlk = validateStatelessTransactions(admittedBlk, chain.mempool).valueOr:
    chain.orphanPool.rejectOrPrune(id, shouldRemember(error.statelessError))
    return err(toBlockApplyError(error))
  chain.applyValidBlock(validBlk, headerState, id, curSlot)

type
  TopologyStatus* {.pure.} = enum
    ParentPresent
    Orphan

proc admitOrBuffer(
    chain: var Chain,
    status: TopologyStatus,
    admittedBlk: AdmittedBlock,
    id: BlockId,
    curSlot: SlotNumber,
): Result[void, BlockApplyError] =
  case status
  of TopologyStatus.Orphan:
    if not chain.orphanPool.addOrphan(admittedBlk):
      return err(BlockApplyError(kind: OrphanAlreadyBuffered))
    err(BlockApplyError(kind: OrphanBuffered))
  of TopologyStatus.ParentPresent:
    chain.applyAdmittedBlock(admittedBlk, id, curSlot)

func checkTopology*(
    header: Header,
    consensus: ConsensusState,
    ledger: Ledger[BlockId],
): Result[TopologyStatus, BlockApplyError] =
  let missing = not ledger.hasState(header.parentBlock)
  if not missing:
    let parentSlot = consensus.slotOf(header.parentBlock).valueOr:
      return err(BlockApplyError(kind: UnviableFork))
    if header.slot <= parentSlot:
      return err(BlockApplyError(kind: InvalidStructure))

  if not consensus.canDescendFromImmutable(header):
    return err(BlockApplyError(kind: UnviableFork))

  ok(if missing: TopologyStatus.Orphan else: TopologyStatus.ParentPresent)

proc tryApplyPromotedOrphan*(
    chain: var Chain,
    admittedBlk: AdmittedBlock,
): Result[void, BlockApplyError] =
  ## Directly applies an admitted block promoted from the orphan pool.
  let
    curSlot = chain.currentWallclockSlot()
    hdr = header(admittedBlk)
    id = ?chain.checkViability(hdr, curSlot)
    status = checkTopology(hdr, chain.consensus, chain.ledger).valueOr:
      chain.orphanPool.reject(id)
      return err(error)
  if status == TopologyStatus.Orphan:
    chain.orphanPool.reject(id)
    return err(BlockApplyError(kind: UnviableFork))

  chain.applyAdmittedBlock(admittedBlk, id, curSlot)

proc tryApplyBlock*(
    chain: var Chain,
    blk: Block,
): Result[void, BlockApplyError] =
  ## Full block ingestion in `valid_header` order, with automatic orphan buffering.
  let
    curSlot = chain.currentWallclockSlot()
    id = ?chain.checkViability(blk.header, curSlot)
    status = checkTopology(blk.header, chain.consensus, chain.ledger).valueOr:
      chain.orphanPool.reject(id)
      return err(error)
    admittedBlk = admitBlock(blk).valueOr:
      return err(toBlockApplyError(error))

  chain.admitOrBuffer(status, admittedBlk, id, curSlot)

proc tryApplyProposalBlock*(
    chain: var Chain,
    admittedBlk: AdmittedBlock,
): Result[void, BlockApplyError] =
  ## Applies a proposal that the gossip gate admitted, or buffers it as an
  ## orphan. Only the rules that need chain state run here.
  # The gate resolved the references, so the mempool is not read again. A
  # second read could miss a transaction that the mempool evicted after the
  # gate accepted, and drop a proposal that was already forwarded.
  let
    curSlot = chain.currentWallclockSlot()
    id = ?chain.checkViability(admittedBlk.header, curSlot)
    status = checkTopology(admittedBlk.header, chain.consensus, chain.ledger).valueOr:
      chain.orphanPool.reject(id)
      return err(error)

  chain.admitOrBuffer(status, admittedBlk, id, curSlot)

{.pop.}
