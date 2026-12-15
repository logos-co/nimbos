# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Composite `LedgerState` (cryptarchia + mantle sub-states) and the
## chain-wide `Ledger[Id]` state-by-block-id map.

# The spec links in this file are to Mantle 1.19.0 and the documents of the
# same commit, the version that this code follows. Mantle 1.20.0 adds
# `fork_digest` to `MantleTx`, and this code does not have it yet:
# https://github.com/logos-co/nimbos/issues/317

{.push raises: [], gcsafe.}

import
  std/tables,
  ./[
    balance, types, cryptarchia_state, channel_state, mantle_state,
    poq_verifier, epoch_state, fee_market, block_rewards, pow_state, zksig_verify,
  ],
  ./sdp/[registry, ops],
  ../core/era/schedule,
  ../core/mantle/gas,
  ../core/types,
  ../utils/hash_trie_map

from ../core/crypto/types import ZkPublicKey
export
  types, balance, cryptarchia_state, channel_state, mantle_state, epoch_state, registry,
  poq_verifier, fee_market, block_rewards, gas, pow_state, zksig_verify

type
  LedgerState* = object
    ## Composite state across all sub-ledgers.
    ##
    ## TODO (perf): LedgerState is currently a value object holding dynamic
    ## sub-states (e.g. CryptarchiaState pending vouchers, Merkle tree holes,
    ## SdpRegistry). Under --mm:refc, passing or returning Result[LedgerState, ...]
    ## across the block execution pipeline causes genericAssign deep-copies of
    ## these collections. Optimize the apply pipeline via in-place mutation
    ## (`var LedgerState` / `Result[void, LedgerError]`) or reference wrapping.
    cryptarchiaLedger*: CryptarchiaState
    sdp*: SdpRegistry
    mantleLedger*: MantleState
    epochs*: EpochTracker
    feeMarket*: FeeMarket
    blockNumber*: uint64 ## applied-block count; genesis state = 0
    feeWindow*: FeeWindow
    pow*: PowState

  Ledger*[Id] = object
    states: Table[Id, LedgerState]
    config: LedgerConfig
    leaderProofVerifier: LeaderProofVerifier
    poqVerifier: ProofOfQuotaVerifier
    zkSigVerifier: ZkSigVerifier

  BlockTxTotals* = object
    executionGas*: Gas
    feeCollected*: GasCost
    feeTip*: GasCost

  BlockRewardSplit = object
    pooledFees: GasCost
    powRefill: GasCost
    blendReward: Value
    leaderReward: Value

func latestUtxos*(s: LedgerState): lent UtxoStore =
  ## The live UTXO set.
  s.cryptarchiaLedger.latestUtxos

func addStake(
    total: var uint64, note: Note, faucetPk: Opt[ZkPublicKey]): Result[void, LedgerError] =
  ## Adds a note's stake to `total` — zero for the faucet note, whose
  ## outsized mint would dominate the lottery.
  let c = if faucetPk.isSome and note.zkPublicKey == faucetPk.get: 0'u64 else: note.value
  if total > uint64.high - c:
    return err(TotalStakeOverflow)
  total += c
  ok()

proc fromUtxos*(
    _: typedesc[LedgerState],
    utxos: openArray[Utxo],
    nonce: FieldElement,
    sdp: sink SdpRegistry,
    cfg: LedgerConfig,
): Result[LedgerState, LedgerError] =
  ## Genesis-style state seeded with epoch bookkeeping from the UTXO set;
  ## total stake is the faucet-filtered note sum, floored at 1.
  var
    s = LedgerState(
      cryptarchiaLedger: CryptarchiaState.init(utxos),
      sdp: sdp,
      mantleLedger: MantleState.init(),
      feeMarket: FeeMarket.init(),
      pow: PowState.init(cfg.pow))
    total = 0'u64
  for u in utxos:
    ?total.addStake(u.note, cfg.faucetPk)
  s.epochs = ?genesisEpochTracker(
    nonce, s.cryptarchiaLedger.latestUtxos.root, max(total, 1), cfg)
  ok(s)

proc fromGenesis*(
    _: typedesc[LedgerState],
    tx: ValidGenesisMantleTx,
    blockId: BlockId,
    nonce: FieldElement,
    sdp: sink SdpRegistry,
    cfg: LedgerConfig,
): Result[LedgerState, LedgerError] =
  ## Genesis state: each op is validated against the state the previous op left.
  ## `tx` carries the stateless checks; no proof is verified, no fee charged.
  const
    genesisEpoch: EpochNumber = 0
    genesisSlot: SlotNumber = 0
  template transfer: untyped = tx.tx.ops[0].payload.transfer
  template inscribe: untyped = tx.tx.ops[1].payload.channelInscribe
  var
    s = LedgerState(
      cryptarchiaLedger: CryptarchiaState.init(),
      sdp: sdp,
      mantleLedger: MantleState.init(),
      feeMarket: FeeMarket.init(),
      # Genesis sets the pool seed, the reward per claim and the reward
      # threshold:
      # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-genesis-block.md#mantle-ledger-initialization
      pow: PowState.init(cfg.pow))
    total = 0'u64
  let r = ?s.cryptarchiaLedger.applyTransferState(
    s.sdp.state.serviceNotes, s.mantleLedger.channelNotes, transfer)
  s.cryptarchiaLedger = r.state
  for note in transfer.outputs.notes:
    ?total.addStake(note, cfg.faucetPk)
  s.mantleLedger = ?s.mantleLedger.tryApplyChannelInscribe(inscribe, genesisSlot)
  # The declaration count is not checked against the Blend minimum network
  # size: the devnet genesis declares one provider under a minimum of two.
  for op in tx.tx.ops.toOpenArray(2, tx.tx.ops.high):
    template decl: untyped = op.payload.sdpDeclare
    # The note key feeds the zkSig check, which genesis skips.
    discard ?validateSdpDeclareState(
      decl, s.sdp.params.minStake, s.cryptarchiaLedger.latestUtxos,
      s.mantleLedger.channelNotes, s.sdp.state)
    s.sdp = ?applySdpDeclare(s.sdp, decl, genesisEpoch)
  s.epochs = ?genesisEpochTracker(
    nonce, s.cryptarchiaLedger.latestUtxos.root, max(total, 1), cfg)
  # Epochs 0 and 1 read the registry snapshot taken at genesis:
  # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-service-declaration-protocol.md#snapshots
  s.sdp = onEpochStarted(s.sdp, genesisEpoch)
  # The genesis block is canonical, so a claim in the first window can
  # refer to it.
  s.pow.blockSlots = s.pow.blockSlots.insert(blockId, genesisSlot)
  ok(s)

func advanceEpochAndMarket*(
    state: sink LedgerState,
    slot: SlotNumber,
    cfg: LedgerConfig,
): Result[LedgerState, LedgerError] =
  ## Advances epoch tracking, runs storage market updates for crossed epochs,
  ## finalizes SDP epoch transitions, and credits epoch vouchers for `slot`.
  var s = state
  # The finished epoch's frozen chain values are the public inputs its
  # activity proofs were generated against. `advanceEpochs` replaces the
  # active epoch, so capture them first.
  let
    outgoing = s.epochs.activeEpoch
    prevEpoch = outgoing.epoch
  s.epochs = ?s.epochs.advanceEpochs(
    slot, s.cryptarchiaLedger.latestUtxos.root, cfg)
  if s.epochs.activeEpoch.epoch > prevEpoch:
    # Storage-market update runs once per crossed epoch: the first iteration
    # consumes the finished epoch's usage counter, later iterations (skipped
    # empty epochs) run with a zero counter, per the per-epoch timeframe.
    for ended in prevEpoch ..< s.epochs.activeEpoch.epoch:
      s.feeMarket = s.feeMarket.updateStorageMarket(
        cfg.eras.parametersOf(ended).storageMarket)
    s.cryptarchiaLedger.leader = ?s.cryptarchiaLedger.leader.addEpochVouchers()
    # Each crossing gives one refill, also when it skips epochs. Skipped
    # epochs have no blocks, so the refill belongs to the last epoch with
    # blocks.
    s.pow = ?s.pow.startEpoch(cfg.pow)
    # Rewards distribute before withdrawal removal, so a withdrawn
    # provider still collects its final reward:
    # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-v1.1-mantle-specification.md#sdp-epoch-finalization
    let (blendRewards, minted) = s.sdp.blendRewards.rotateEpoch(
      prevEpoch, s.epochs.activeEpoch.epoch,
      s.sdp.activeBlendProviders(prevEpoch),
      s.epochs.activeEpoch.nonce, s.sdp.params.rewardsParams,
      PoqChainContext(
        polLedgerAged: outgoing.agedUtxoRoot,
        polEpochNonce: outgoing.nonce,
        lottery0: outgoing.lottery0,
        lottery1: outgoing.lottery1,
        powBlendDifficulty: outgoing.powBlendDifficulty))
    s.sdp.blendRewards = blendRewards
    s.sdp = onEpochStarted(s.sdp, s.epochs.activeEpoch.epoch)
    # Reward notes enter the live UTXO set in mint order, before the
    # leader proof is checked against the latest root.
    s.cryptarchiaLedger = s.cryptarchiaLedger.insertMintedUtxos(minted)
  ok(s)

proc advanceAndVerifyLeader*(
    state: sink LedgerState,
    slot: SlotNumber,
    proof: ProofOfLeadership,
    cfg: LedgerConfig,
    verifyProof: LeaderProofVerifier,
): Result[LedgerState, LedgerError] =
  ## Advances the epoch pipeline to `slot`, then verifies the leader proof
  ## against the advanced state. Returns that state. Does no block bookkeeping.
  let
    s = ?state.advanceEpochAndMarket(slot, cfg)
    active = s.epochs.activeEpoch
    public = LeaderPublic(
      slot: slot,
      epochNonce: active.nonce,
      lottery0: active.lottery0,
      lottery1: active.lottery1,
      agedRoot: active.agedUtxoRoot,
      latestRoot: s.cryptarchiaLedger.latestUtxos.root)
    verified = verifyProof(proof, public).valueOr:
      return err(VerifierNotInitialised)
  if not verified:
    return err(InvalidProofOfLeadership)
  ok(s)

proc tryApplyHeader*(
    state: sink LedgerState,
    slot: SlotNumber,
    proof: ProofOfLeadership,
    uncleSlots: openArray[SlotNumber],
    cfg: LedgerConfig,
    verifyProof: LeaderProofVerifier = verifyLeaderProof,
): Result[LedgerState, LedgerError] =
  ## `advanceAndVerifyLeader`, then leader, entropy and occupied-slot bookkeeping.
  var s = ?state.advanceAndVerifyLeader(slot, proof, cfg, verifyProof)
  s.cryptarchiaLedger.leader =
    s.cryptarchiaLedger.leader.recordBlockLeader(proof.leaderVoucher)

  let entropy = frFromBytesLE(proof.entropyContribution).valueOr:
    return err(InvalidProofOfLeadership)
  s.epochs = s.epochs.recordBlock(slot, entropy, uncleSlots)
  ok(s)

func opGasMultiplier(op: Op, proof: OpProof): Result[uint16, LedgerError] =
  ## Gas multiplier of `op`: the signature count of its channel multisig proof.
  # `verifyChannelMultiSig` accepts only a count equal to the threshold in the
  # channel state (0 for a channel that does not exist yet). So, for an
  # accepted op, the count is the threshold that the spec prices.
  let expectedKind = expectedOpProofKindForOpcode(op.opcode).valueOr:
    return err(error.toLedgerError)
  if proof.kind != expectedKind:
    return err(PermanentInvalidTxProof)
  case op.payload.kind
  of ChannelConfig:
    ok(uint16(proof.channelConfigOpProof.signatures.len))
  of ChannelWithdraw:
    ok(uint16(proof.channelWithdrawOpProof.signatures.len))
  of ChannelTransfer:
    ok(uint16(proof.channelTransferOpProof.signatures.len))
  else:
    ok(1'u16)

proc tryApplyTx*(
    s: var LedgerState,
    tx: ValidSignedMantleTx,
    epoch: EpochNumber,
    slot: SlotNumber,
    cfg: LedgerConfig,
    verifyPoq: ProofOfQuotaVerifier,
    verifyZk: ZkSigVerifier,
): Result[Balance, LedgerError] =
  ## Applies one transaction in-place; the returned balance is the Transfer-only
  ## delta. `slot` is used by channel ops for sequencer rotation.
  ## Note: Structural and cryptographic validation is guaranteed at compile-time
  ## via `ValidSignedMantleTx`.
  var balance = Balance.zero
  for i in 0 ..< tx.tx.ops.len:
    let
      op = tx.tx.ops[i]
      proof = tx.opProofs[i]
    case op.payload.kind
    of Transfer:
      let r =
        ?s.cryptarchiaLedger.tryApplyTransfer(
          s.sdp.state.serviceNotes, s.mantleLedger.channelNotes,
          op.payload.transfer, proof.transferProof, tx.hash, verifyZk,
        )
      s.cryptarchiaLedger = r.state
      balance = ?balance.checkedAdd(r.balance)
    of SdpDeclare:
      s.sdp = ?tryApplySdpDeclare(
        s.sdp,
        op.payload.sdpDeclare,
        proof.declarationProof,
        tx.hash,
        s.cryptarchiaLedger.latestUtxos,
        s.mantleLedger.channelNotes,
        epoch,
        verifyZk,
      )
    of SdpWithdraw:
      s.sdp = ?tryApplySdpWithdraw(
        s.sdp,
        op.payload.sdpWithdraw,
        proof.sdpWithdrawProof,
        tx.hash,
        s.cryptarchiaLedger.latestUtxos,
        epoch,
        verifyZk,
      )
    of SdpActive:
      s.sdp = ?tryApplySdpActive(
        s.sdp,
        op.payload.sdpActive,
        proof.sdpActiveProof,
        tx.hash,
        epoch,
        verifyPoq,
        verifyZk,
      )
    of ChannelInscribe:
      s.mantleLedger = ?s.mantleLedger.tryApplyChannelInscribe(
        op.payload.channelInscribe, slot,
      )
    of ChannelConfig:
      s.mantleLedger = ?s.mantleLedger.tryApplyChannelConfig(
        op.payload.channelConfig, proof.channelConfigOpProof, tx.hash, slot,
      )
    of ChannelDeposit:
      let r = ?s.mantleLedger.tryApplyChannelDeposit(
        s.cryptarchiaLedger, s.sdp.state.serviceNotes,
        op.payload.channelDeposit, proof.channelDepositProof, tx.hash, verifyZk,
      )
      # Field-wise update: a whole-object constructor would reset omitted fields.
      s.cryptarchiaLedger = r.cs
      s.mantleLedger = r.ms
    of ChannelWithdraw:
      s.mantleLedger = ?s.mantleLedger.tryApplyChannelWithdraw(
        s.cryptarchiaLedger, s.sdp.state.serviceNotes,
        op.payload.channelWithdraw, proof.channelWithdrawOpProof, tx.hash,
      )
    of ChannelTransfer:
      let r = ?s.mantleLedger.tryApplyChannelTransfer(
        s.cryptarchiaLedger, s.sdp.state.serviceNotes,
        op.payload.channelTransfer, proof.channelTransferOpProof, tx.hash,
      )
      s.cryptarchiaLedger = r.cs
      s.mantleLedger = r.ms
    of LeaderClaim:
      s.cryptarchiaLedger = ?s.cryptarchiaLedger.tryApplyLeaderClaim(
        op.payload.leaderClaim,
      )
    of ClaimPowReward:
      # The claim adds nothing to the balance. Its note is in the UTXO set
      # immediately, so a later Transfer of the same transaction can spend it
      # and pay the fee.
      template claim: untyped = op.payload.claimPowReward
      let reward = s.pow.epochReward
      s.pow = ?s.pow.tryApplyClaim(
        claim, proof.claimPowRewardProof, tx.hash, slot,
        s.epochs.activeEpoch.nonce, s.epochs.previousNonce, cfg.pow, verifyZk)
      s.cryptarchiaLedger = s.cryptarchiaLedger.insertMintedUtxos(
        [powClaimUtxo(claim, reward)])
  ok(balance)

func txExecutionGas*(
    tx: ValidSignedMantleTx,
    gas: GasProfile,
): Result[Gas, LedgerError] =
  ## The execution gas of `tx` under the gas profile `gas`.
  var total = Gas(0)
  for i in 0 ..< tx.tx.ops.len:
    let
      op = tx.tx.ops[i]
      proof = tx.opProofs[i]
      multiplier = ? opGasMultiplier(op, proof)
      opGas = execution_gas(op, multiplier, gas).valueOr:
        return err(GasOverflow)
      added = checkedAdd(total, opGas).valueOr:
        return err(GasOverflow)
    total = added
  ok(total)

func mandatory_fees*(
    s: LedgerState,
    execGas: Gas,
    txByteLen: int,
): Result[tuple[totalCost: GasCost, executionGas, storageGas: Gas], LedgerError] =
  let
    storageGas = storage_gas(txByteLen)
    prices = s.feeMarket.gasPrices
    executionCost = execGas.checkedMul(prices.executionBaseFee).valueOr:
      return err(GasOverflow)
    storageCost = storageGas.checkedMul(prices.storageGasPrice).valueOr:
      return err(GasOverflow)
    totalCost = executionCost.checkedAdd(storageCost).valueOr:
      return err(GasOverflow)
  ok((totalCost: totalCost, executionGas: execGas, storageGas: storageGas))

func mandatory_fees*(
    s: LedgerState,
    tx: ValidSignedMantleTx,
    gas: GasProfile,
): Result[tuple[totalCost: GasCost, executionGas, storageGas: Gas], LedgerError] =
  let
    execGas = ? txExecutionGas(tx, gas)
    txByteLen = byteLen(tx)
  s.mandatory_fees(execGas, txByteLen)

func computeBlockRewards(
    s: LedgerState, totalFeeCollected, totalFeeTip: GasCost,
    rewards: BlockRewardsParameters, cfg: LedgerConfig,
): Result[BlockRewardSplit, LedgerError] =
  # The pool takes a share of the collected fees. The rest is pooled for the
  # block rewards:
  # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/overview-cryptoeconomics.md#proof-of-work-reward-pool
  let
    powRefill = feeShare(totalFeeCollected, cfg.pow)
    # `powRefill` is at most `totalFeeCollected`, so this cannot wrap.
    pooledFees = totalFeeCollected - powRefill
    # The sum the emission formula sees includes this block's own net fee.
    (blendReward, leaderShare) = block_reward(
      s.epochs.activeEpoch.totalStake,
      s.feeWindow.summedFees(s.blockNumber + 1, pooledFees),
      pooledFees,
      rewards)
    leaderReward = leaderShare.checkedAdd(totalFeeTip).valueOr:
      return err(GasOverflow)
  if s.sdp.blendRewards.epochIncome.checkedAdd(blendReward).isNone or
      s.cryptarchiaLedger.leader.pendingReward.checkedAdd(leaderReward).isNone or
      s.pow.pendingRefill.checkedAdd(powRefill).isNone:
    return err(BalanceOutOfRange)
  ok(BlockRewardSplit(
    pooledFees: pooledFees,
    powRefill: powRefill,
    blendReward: blendReward,
    leaderReward: leaderReward,
  ))

func checkBlockRewards*(
    s: LedgerState, totalFeeCollected, totalFeeTip: GasCost,
    rewards: BlockRewardsParameters, cfg: LedgerConfig,
): Result[void, LedgerError] =
  discard ?s.computeBlockRewards(totalFeeCollected, totalFeeTip, rewards, cfg)
  ok()

func creditBlockRewards*(
    state: sink LedgerState, totalFeeCollected, totalFeeTip: GasCost,
    rewards: BlockRewardsParameters, cfg: LedgerConfig,
): Result[LedgerState, LedgerError] =
  ## Closes one block: diverts the PoW share of its fees, records the net
  ## fee and credits the leader pool. `rewards` is of the era of the block.
  let split = ?state.computeBlockRewards(
    totalFeeCollected, totalFeeTip, rewards, cfg)
  var s = state
  s.blockNumber += 1
  s.feeWindow.update(s.blockNumber, split.pooledFees)
  s.sdp.blendRewards = ?s.sdp.blendRewards.addIncome(split.blendReward)
  s.cryptarchiaLedger.leader =
    ?s.cryptarchiaLedger.leader.addPendingRewards(split.leaderReward)
  s.pow = ?s.pow.addPendingRefill(split.powRefill)
  ok(s)

proc applyTxStep*(
    s: var LedgerState,
    tx: ValidSignedMantleTx,
    slot: SlotNumber,
    cfg: LedgerConfig,
    totalCost: GasCost,
    execGas, storageGas: Gas,
    totals: var BlockTxTotals,
    verifyPoq: ProofOfQuotaVerifier,
    verifyZk: ZkSigVerifier,
): Result[void, LedgerError] =
  # The state, not the caller, is the source of truth for the epoch.
  let txBalance =
    ?s.tryApplyTx(tx, s.epochs.activeEpoch.epoch, slot, cfg, verifyPoq, verifyZk)
  if not txBalance.covers(totalCost):
    return err(InsufficientBalance)
  totals.feeCollected = totals.feeCollected.checkedAdd(totalCost).valueOr:
    return err(GasOverflow)
  # tx_priority_tip = checked_uint64(tx_balance - tx_mandatory_fee): only
  # the difference is narrowed — a wide balance with a small tip stays valid.
  let tip = ?checked_uint64(?txBalance.checkedSub(totalCost.to(Balance)))
  totals.feeTip = totals.feeTip.checkedAdd(tip).valueOr:
    return err(GasOverflow)
  totals.executionGas = totals.executionGas.checkedAdd(execGas).valueOr:
    return err(GasOverflow)
  # `G_max` comes from the era of the slot of the block.
  let era = cfg.eras.era_of_slot(slot)
  if totals.executionGas > cfg.eras.parameters(era).executionMarket.maxGasPerBlock:
    return err(TooMuchExecutionGas)
  # Per-epoch usage counter driving the storage market (spec C_usage).
  s.feeMarket.storageGasConsumedInEpoch =
    s.feeMarket.storageGasConsumedInEpoch.checkedAdd(storageGas).valueOr:
      return err(GasOverflow)
  ok()

proc tryApplyTxns*(
    state: sink LedgerState,
    txs: openArray[ValidSignedMantleTx],
    slot: SlotNumber,
    blockId: BlockId,
    cfg: LedgerConfig,
    verifyPoq: ProofOfQuotaVerifier,
    verifyZk: ZkSigVerifier,
): Result[LedgerState, LedgerError] =
  ## Applies a block's transactions in order under the state's active epoch;
  ## each tx's transfer surplus must cover its total gas cost.
  var
    s = state
    totals: BlockTxTotals
  # The gas profile, the market and the rewards use the era of the slot of
  # the block.
  let era = cfg.eras.era_of_slot(slot)
  template record: EraParameters = cfg.eras.parameters(era)
  for tx in txs:
    let (totalCost, execGas, storageGas) =
      ?s.mandatory_fees(tx, record.gasProfile)
    ?applyTxStep(
      s, tx, slot, cfg, totalCost, execGas, storageGas, totals,
      verifyPoq, verifyZk)
  s = ?s.creditBlockRewards(
    totals.feeCollected, totals.feeTip, record.blockRewards, cfg)
  s.feeMarket = s.feeMarket.updateExecutionMarket(
    totals.executionGas, record.executionMarket)
  # Per-epoch load counter driving the Blend difficulty retarget.
  s.epochs = s.epochs.recordBlockTxs(uint64(txs.len))
  # The block is not in the window while its own claims run. A claim cannot
  # name the block that holds it: that hash is not known at signing time.
  s.pow = s.pow.closeBlock(blockId, slot, cfg.pow)
  ok(s)

func init*[Id](
    _: typedesc[Ledger[Id]],
    id: Id,
    state: LedgerState,
    config: LedgerConfig,
    leaderProofVerifier: LeaderProofVerifier = verifyLeaderProof,
    poqVerifier: ProofOfQuotaVerifier = verifyProofOfQuota,
    zkSigVerifier: ZkSigVerifier = verifyZkSig,
): Ledger[Id] =
  ## Constructs a Ledger seeded with one `(id, state)` entry.
  var states: Table[Id, LedgerState]
  states[id] = state
  Ledger[Id](
    states: states,
    config: config,
    leaderProofVerifier: leaderProofVerifier,
    poqVerifier: poqVerifier,
    zkSigVerifier: zkSigVerifier,
  )

func state*[Id](l: Ledger[Id], id: Id): Opt[LedgerState] =
  # `Table.[]` raises KeyError; `getOrDefault` doesn't. Two lookups, but
  # this is a cold-path API.
  if id in l.states:
    Opt.some(l.states.getOrDefault(id))
  else:
    Opt.none(LedgerState)

# Benchmark over 100M iterations (Apple Silicon, -d:release --opt:speed):
#   1. func (no inline) : ~5.12 ns / call (Table lookup dominates; call overhead ~0.2 ns)
#   2. func {.inline.}  : ~4.95 ns / call
#   3. template         : ~4.95 ns / call
func hasState*[Id](l: Ledger[Id], id: Id): bool {.inline.} =
  id in l.states

# Benchmark over 100M iterations (Apple Silicon, -d:release --opt:speed):
#   1. func (no inline) : ~0.24 ns / call
#   2. func {.inline.}  : ~0.23 ns / call
#   3. template         : ~0.24 ns / call
func config*[Id](l: Ledger[Id]): lent LedgerConfig {.inline.} =
  l.config

# Benchmark over 100M iterations (Apple Silicon, -d:release --opt:speed):
#   1. func (no inline) : ~1.80 ns / call
#   2. func {.inline.}  : ~1.25 ns / call (~30% faster, eliminates call frame overhead)
#   3. template         : ~1.22 ns / call (equivalent to {.inline.} within noise)
template leaderProofVerifier*[Id](l: Ledger[Id]): LeaderProofVerifier =
  l.leaderProofVerifier

template poqVerifier*[Id](l: Ledger[Id]): ProofOfQuotaVerifier =
  l.poqVerifier

template zkSigVerifier*[Id](l: Ledger[Id]): ZkSigVerifier =
  l.zkSigVerifier

func commitUpdate*[Id](
    l: var Ledger[Id],
    id: Id,
    state: sink LedgerState,
) =
  ## Installs ``state`` at ``id``. Epoch-boundary effects were already
  ## applied by `tryApplyHeader` when the state was prepared.
  l.states[id] = state

func pruneStateAt*[Id](l: var Ledger[Id], id: Id) =
  l.states.del(id)

proc prepareUpdate*[Id](
    l: Ledger[Id],
    slot: SlotNumber,
    blockId: BlockId,
    headerState: sink LedgerState,
    txs: openArray[ValidSignedMantleTx],
): Result[LedgerState, LedgerError] =
  ## Applies transactions to a pre-validated headerState.
  headerState.tryApplyTxns(
    txs, slot, blockId, l.config, l.poqVerifier, l.zkSigVerifier)

{.pop.}
