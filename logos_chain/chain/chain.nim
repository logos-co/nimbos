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
  ../deployment/deployment_settings,
  ../ledger/ledger,
  ../mempool,
  ./[block_store, block_validation, genesis, orphan_pool, proposal, uncle_validation]

export types, genesis, block_store, mempool, block_validation, orphan_pool, proposal,
  uncle_validation, consensus_state
export ledger except config

const DefaultSecurityParam*: uint64 = 1'u64

type
  Chain* = object
    genesisBlock*: ValidBlock
    blockStore*: BlockStore
    consensus*: ConsensusState
    ledger*: Ledger[BlockId]
    mempool*: Mempool
    wallclock*: WallclockFn ## the time that gives the wallclock slot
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
  ## Ledger configuration from validated deployment settings, from era 0.
  # The ledger reads only era 0 until the rules across eras exist. The
  # loader refuses a schedule of more than one era.
  let
    c = settings.eras.parameters(0).cryptarchia
    f = c.slotActivationCoeff
    # Each supported `f` is 1 / den. So N_b is the phase sum times
    # `security_param`, which is 3 or more, and the reward divisor is not zero.
    expectedBlocksPerEpoch = settings.eras.expectedBlocksPerEpoch(0)
  LedgerConfig(
    eras: settings.eras,
    faucetPk: Opt.some(settings.genesisState.faucetZkPublicKey),
    uncleWindowSlots: slotsForBlocks(c.uncleReferenceWindowInBlock, f),
    pow: PowRewardConfig(
      genesisPool: settings.genesisPool,
      rateNum: c.rateNum,
      # Config load guarantees that the product fits 128 bits.
      rateDenominator: c.rateDen.u128 * c.targetClaimsPerBlock.u128 *
        expectedBlocksPerEpoch.u128,
      powShare: c.powShare,
      shareDen: c.shareDen,
      rewardTargetCap: c.rewardTargetCap,
      rewardTargetFloor: stuint(c.rewardTargetFloor, 512),
      emaSmoothingFactor: stuint(c.emaSmoothingFactor, 512),
      emaSmoothingPrecision: stuint(c.emaSmoothingPrecision, 512),
      targetClaimsPerBlock: stuint(c.targetClaimsPerBlock, 512),
      window: c.slotWindow))

func init*(
    T: type Chain,
    genesisBlock: ValidBlock,
    ledger: Ledger[BlockId],
    densitySlotWindow: uint64,
    securityParam: uint64 = DefaultSecurityParam,
    wallclock: WallclockFn = nowWallclockSeconds,
): T =
  let secParam = max(securityParam, DefaultSecurityParam)
  T(
    genesisBlock: genesisBlock,
    blockStore: BlockStore.init(genesisBlock),
    consensus: ConsensusState.init(
      genesisHeader = genesisBlock.header,
      securityParam = secParam,
      densitySlotWindow = densitySlotWindow,
      forkChoiceRule = ForkChoiceRule.Bootstrap,
    ),
    ledger: ledger,
    # The capacity is a local memory limit and not a spec rule. It reads the
    # record of era 0 only.
    mempool: Mempool.init(ledger.config.eras, maxMempoolCapacity(
      secParam, ledger.config.eras.parameters(0).cryptarchia.maxTransactions)),
    wallclock: wallclock,
    orphanPool: OrphanPool(),
  )

proc init*(
    T: type Chain,
    settings: DeploymentSettings,
    leaderProofVerifier: LeaderProofVerifier = verifyLeaderProof,
    poqVerifier: ProofOfQuotaVerifier = verifyProofOfQuota,
): Result[T, string] =
  let
    validGenesisTx = settings.genesisState.validGenesisTx
    param = cryptarchiaParameter(validGenesisTx).valueOr:
      return err("chain: " & $error)
    genesisBlock = createGenesisBlock(validGenesisTx)
  # A stale body_root in the settings file must fail at start-up, not later.
  if genesisBlock.header != settings.genesisState.header:
    return err(
      "chain: genesis header in deployment settings does not match the genesis transaction")
  let
    cfg = ledgerConfig(settings)
    record = settings.eras.parameters(0)
    sdp = SdpRegistry.init(
      record, blendRewardsParams(record, settings.eras.epoch_length(0)))
    genesisState = LedgerState.fromGenesis(
        validGenesisTx, blockId(genesisBlock.header), param.epochNonce, sdp,
        cfg).valueOr:
      return err("chain: failed to build the genesis state: " & $error)
  ok(T.init(
    genesisBlock,
    Ledger[BlockId].init(
      blockId(genesisBlock.header), genesisState, cfg, leaderProofVerifier,
      poqVerifier),
    securityParam = uint64(record.cryptarchia.securityParam),
    densitySlotWindow =
      record.cryptarchia.epochSchedule.basePeriodLength div 4))

func eras*(chain: Chain): lent EraSchedule =
  ## The era schedule of the deployment.
  chain.ledger.config.eras

proc currentWallclockSlot*(chain: Chain): SlotNumber =
  ## Slot containing the current time. Slot 0 before genesis.
  # The spec defines `slot_of_time` only from genesis on.
  chain.eras.slot_of_time(chain.wallclock()).get(0)

proc readdBranchTxs(chain: var Chain, fromId, toId: BlockId) =
  # TODO: In Bootstrap mode, reorganizations can span deep forks (potentially back to genesis /
  # hundreds of thousands of blocks). Walking and re-adding transactions across arbitrarily deep
  # abandoned branches can flood the mempool with stale or expired transactions and cause massive
  # CPU and memory spikes. Bound transaction re-addition during deep bootstrap reorgs (e.g. only
  # restore transactions within the last k blocks from oldTip, or skip when reorg depth exceeds k).
  # TODO(mempool): Mempool, Transaction Admission: "All three follow this procedure",
  # the procedure of Transaction Admission. This path does not apply the size
  # limit and the stateless checks of the era in force again. With one era
  # the result is the same.
  # https://github.com/logos-co/nimbos/issues/329
  let
    now = chain.wallclock()
    # The slot comes from the same clock read as `now`. Slot 0 before genesis.
    nowSlot = chain.eras.slot_of_time(now).get(0)
  var curr = fromId
  while not curr.isZero and curr != toId:
    let b = chain.blockStore.getBlock(curr).valueOr:
      warn "Missing block during reorg transaction re-addition",
          missingBlockId = curr, toId = toId
      break
    for vtx in b.txs:
      discard chain.mempool.add(vtx, nowSlot, now)
    curr = header(b).parentBlock

proc removeBranchTxs(chain: var Chain, fromId, toId: BlockId) =
  let now = chain.wallclock()
  var curr = fromId
  while not curr.isZero and curr != toId:
    let b = chain.blockStore.getBlock(curr).valueOr:
      warn "Missing block during reorg transaction removal",
          missingBlockId = curr, toId = toId
      break
    chain.mempool.pruneTxs(b.txs, now)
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

proc updateLibAndPrune(chain: var Chain) =
  let
    oldLibId = chain.consensus.latestImmutable.id
    prunedBlockIds = chain.consensus.tryUpdateLib()
  for prunedId in prunedBlockIds:
    chain.blockStore.del(prunedId)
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
  # Advances LIB held at genesis during Bootstrap; O(1) no-op on grace-period restarts
  # once persistent startup reload restores `latestImmutable` (`immHeight == oldImmHeight`).
  chain.updateLibAndPrune()

proc handleTipChange(chain: var Chain, oldTip, newTip: BlockId) =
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
  chain.removeBranchTxs(newTip, lcaId)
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
    chain.updateLibAndPrune()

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
): Result[void, BlockApplyError] =
  let
    preparedState = prepareBlockUpdate(validBlk, chain.ledger, headerState).valueOr:
      chain.orphanPool.rejectOrPrune(id, shouldRemember(error.ledgerError))
      return err(BlockApplyError(kind: LedgerRejected, ledgerError: error.ledgerError))
    oldTip = chain.consensus.canonicalTip.id

  if not chain.consensus.addHeaderAndTryUpdateTip(validBlk.header, id):
    chain.orphanPool.reject(id)
    return err(BlockApplyError(kind: UnviableFork))
  chain.blockStore.put(id, validBlk)
  chain.ledger.commitUpdate(id, preparedState)
  let newTip = chain.consensus.canonicalTip.id
  chain.handleTipChange(oldTip, newTip)
  # Mempool, Effects of Retirement: the node retires the transactions that
  # Expiry selects "when it processes a block, and after it retires
  # transactions for Inclusion in a Canonical Block".
  chain.mempool.retireExpired(chain.wallclock())
  ok()

proc applyAdmittedBlock(
    chain: var Chain,
    admittedBlk: AdmittedBlock,
    id: BlockId,
): Result[void, BlockApplyError] =
  # Mempool, Effects of Retirement: the node "runs `prune` before it ...
  # processes a block". For a proposal from gossip, the gate also ran `prune`
  # before it resolved the references.
  chain.mempool.prune(chain.wallclock())
  # PoL, then uncles, then transactions, as in steps 2, 3 and 6 of Block
  # Proposal Validation. A synced block has no order rule, so it uses the same
  # order. The order does not change whether the block is accepted. A sender
  # without stake fails at one proof check, before the up to `max_uncles` uncle
  # signature and proof checks. A bad uncle fails before the transaction
  # checks, whose cost grows with the block.
  let headerState = validatePol(admittedBlk, chain.ledger).valueOr:
    chain.orphanPool.rejectOrPrune(id, shouldRemember(error.ledgerError))
    return err(toBlockApplyError(error))
  validateUncles(admittedBlk, chain.consensus, chain.ledger).isOkOr:
    chain.orphanPool.reject(id)
    return err(BlockApplyError(kind: UncleRejected, uncleError: error))
  let validBlk = validateStatelessTransactions(
      admittedBlk, chain.mempool, chain.eras).valueOr:
    chain.orphanPool.rejectOrPrune(id, shouldRemember(error.statelessError))
    return err(toBlockApplyError(error))
  chain.applyValidBlock(validBlk, headerState, id)

type
  TopologyStatus* {.pure.} = enum
    ParentPresent
    Orphan

proc admitOrBuffer(
    chain: var Chain,
    status: TopologyStatus,
    admittedBlk: AdmittedBlock,
    id: BlockId,
): Result[void, BlockApplyError] =
  case status
  of TopologyStatus.Orphan:
    if not chain.orphanPool.addOrphan(admittedBlk):
      return err(BlockApplyError(kind: OrphanAlreadyBuffered))
    err(BlockApplyError(kind: OrphanBuffered))
  of TopologyStatus.ParentPresent:
    chain.applyAdmittedBlock(admittedBlk, id)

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

  chain.applyAdmittedBlock(admittedBlk, id)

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
    admittedBlk = admitBlock(blk, chain.eras).valueOr:
      return err(toBlockApplyError(error))

  chain.admitOrBuffer(status, admittedBlk, id)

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

  chain.admitOrBuffer(status, admittedBlk, id)

{.pop.}
