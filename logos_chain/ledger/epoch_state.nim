# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  ../consensus/clock,
  ../zk/pol_lottery,
  ../zk/poseidon2/hasher,
  ./blend_difficulty,
  ./block_density,
  ./stake_inference,
  ./types

from stew/byteutils import toBytes
from ../core/era/parameters import CryptarchiaParameters
from ../core/era/schedule import
  epoch_of_slot, epochSchedule, nonceContributionPeriod, parametersOf
from ../core/mantle/primitives import slotToFr

export clock, types, hasher, block_density, blend_difficulty

type EpochState = object
  ## The spec's Epoch State `(C_LEAD, η, D)` plus cached lottery coefficients.
  epoch*: EpochNumber
  nonce*: FieldElement ## η — frozen at nonceSnapshot(epoch)
  agedUtxoRoot*: FieldElement ## C_LEAD — frozen at stakeDistributionSnapshot(epoch)
  totalStake*: uint64 ## D — inferred, density-adjusted
  lottery0*: FieldElement ## t₀ for `totalStake`
  lottery1*: FieldElement ## t₁ for `totalStake`
  powBlendDifficulty*: FieldElement ## d_blend — per-epoch Blend PoW threshold

let EpochNonceV1: FieldElement =
  # Nonce-chain domain separator, decoded once at module init; reading it
  # makes the nonce helpers procs.
  frFromBytesLE("EPOCH_NONCE_V1".toBytes).expect("14 bytes < order")

func withLottery(
    state: EpochState, totalStake: uint64,
    values: tuple[t0, t1: FieldElement],
): EpochState =
  var next = state
  next.totalStake = totalStake
  next.lottery0 = values.t0
  next.lottery1 = values.t1
  next

func withLottery(
    state: EpochState, totalStake: uint64, f: Ratio,
): Result[EpochState, LedgerError] =
  ## Copy of `state` with `totalStake` and freshly derived (t₀, t₁).
  let values = lottery_constants(f, totalStake).valueOr:
    return err(UnsupportedLotteryF)
  ok(state.withLottery(totalStake, values))

func genesisEpochState*(
    epoch: EpochNumber,
    nonce: FieldElement,
    root: FieldElement,
    totalStake: uint64,
    c: CryptarchiaParameters,
): Result[EpochState, LedgerError] =
  ## Seed state for epoch 0 (active) or epoch 1 (next) at chain start.
  # Epochs 0 and 1 carry the base Blend difficulty. No complete input
  # epoch exists for the retarget before epoch 2.
  EpochState(
    epoch: epoch, nonce: nonce, agedUtxoRoot: root,
    powBlendDifficulty: blendDifficultyBase(c)
  ).withLottery(totalStake, c.slotActivationCoeff)

proc accumulateNonce*(
    prevNonce: FieldElement,
    entropyContribution: FieldElement,
    slot: SlotNumber,
): FieldElement =
  ## One step of the nonce chain:
  ## `η' = zkHASH(EPOCH_NONCE_V1 ‖ η ‖ ρ_LEAD ‖ Fr(slot))`.
  Poseidon2Hasher.digest(
    [EpochNonceV1, prevNonce, entropyContribution, slotToFr(slot)])

func updateFromLedger*(
    state: EpochState,
    runningNonce: FieldElement,
    latestRoot: FieldElement,
    lastAppliedSlot: SlotNumber,
    eras: EraSchedule,
): EpochState =
  ## Chase-and-freeze of the next-epoch snapshots: each follows the running
  ## value (pre-block) while strictly before its snapshot slot, then freezes.
  var next = state
  if lastAppliedSlot < eras.nonceSnapshot(state.epoch):
    next.nonce = runningNonce
  if lastAppliedSlot < eras.stakeDistributionSnapshot(state.epoch):
    next.agedUtxoRoot = latestRoot
  next

type EpochTracker* = object
  ## Per-fork epoch bookkeeping carried in each block's ledger state.
  nonce*: FieldElement ## running nonce — evolves with every block, never freezes
  lastAppliedSlot*: SlotNumber
  activeEpoch*: EpochState ## governs the current epoch's lottery
  nextEpoch*: EpochState ## being chased/frozen for epoch + 1
  previousNonce*: FieldElement ## η of the epoch before the active epoch
  blockDensity*: BlockDensity
  txDensity*: TxDensity ## per-epoch load feeding the Blend difficulty

func genesisEpochTracker*(
    nonce, root: FieldElement,
    totalStake: uint64,
    cfg: LedgerConfig,
): Result[EpochTracker, LedgerError] =
  ## Chain-start bookkeeping: epoch-0 and epoch-1 states both seeded from
  ## the genesis values, density window over epoch 0's first two phases.
  let epoch0 = ?genesisEpochState(
    0, nonce, root, totalStake, cfg.eras.parametersOf(0).cryptarchia)
  # Epoch 1 takes the values of era 0. This is correct while the schedule
  # has one era: https://github.com/logos-co/nimbos/issues/329
  var epoch1 = epoch0
  epoch1.epoch = 1
  # Epoch 0 has no earlier epoch. The genesis nonce as the previous nonce
  # makes a claim in epoch 0 accept one nonce only.
  ok(EpochTracker(
    nonce: nonce,
    lastAppliedSlot: 0,
    activeEpoch: epoch0,
    nextEpoch: epoch1,
    previousNonce: nonce,
    blockDensity: BlockDensity.init(0, cfg.eras)))

func rotate(
    t: EpochTracker, newEpoch: EpochNumber, latestRoot: FieldElement,
    cfg: LedgerConfig,
): Result[EpochTracker, LedgerError] =
  # Promote the buffered next-epoch state (or synthesize one from the
  # running values when whole epochs passed without a block — nothing was
  # snapshotted then), refresh D from the observed density plus one
  # zero-density correction per skipped epoch, reseed the next snapshot.
  # One inference after each epoch from the active epoch to `newEpoch`. It
  # measures with `f` and the period of the era of the measured epoch, and
  # infers with the learning rate of the era of the next epoch. A skipped
  # epoch has no blocks.
  template c(epoch: EpochNumber): untyped =
    cfg.eras.parametersOf(epoch).cryptarchia
  var stake = t.activeEpoch.totalStake
  for measured in t.activeEpoch.epoch ..< newEpoch:
    stake = total_stake_inference(
      stake,
      if measured == t.activeEpoch.epoch: t.blockDensity.density else: 0,
      cfg.eras.epochSchedule(measured).nonceContributionPeriod,
      c(measured + 1).learningRate, c(measured).slotActivationCoeff)
  # Blend difficulty chain: one epoch close per crossed epoch. A skipped
  # epoch reads as no load and eases the threshold one clamp step.
  # Epoch e+1's value derives from epoch e-1's closed load and epoch e's
  # value. Both are final when the crossing applies, so this computation
  # equals the freeze at the snapshot slot. Genesis seeding covers epochs
  # 0 and 1. Every value computed here is for an epoch >= 2.
  # The final crossing is peeled off the loop: `promotedDifficulty` is
  # the loop's carry, and the last compute seeds the new next epoch. Each
  # value uses the record of the era of the epoch that it is for.
  var
    density = t.txDensity
    promotedDifficulty = t.nextEpoch.powBlendDifficulty
  for epoch in (t.activeEpoch.epoch + 1) ..< newEpoch:
    density = density.closeEpoch()
    promotedDifficulty = compute_epoch_blend_difficulty(
      density.lastClosedOrEmpty(), promotedDifficulty, c(epoch + 1))
  density = density.closeEpoch()
  let
    seedDifficulty = compute_epoch_blend_difficulty(
      density.lastClosedOrEmpty(), promotedDifficulty, c(newEpoch + 1))
    values = lottery_constants(c(newEpoch).slotActivationCoeff, stake).valueOr:
      return err(UnsupportedLotteryF)
    promoted =
      if newEpoch == t.activeEpoch.epoch + 1:
        t.nextEpoch
      else:
        EpochState(epoch: newEpoch, nonce: t.nonce, agedUtxoRoot: latestRoot)
  var next = t
  # This value is the nonce of epoch newEpoch - 1. After one epoch without
  # a block it is the nonce that `nextEpoch` froze. After more such epochs,
  # that epoch started after the last block, so its nonce is the running
  # nonce.
  # `advanceEpochs` updates `nextEpoch` before this call.
  next.previousNonce =
    if newEpoch == t.activeEpoch.epoch + 1:
      t.activeEpoch.nonce
    elif newEpoch == t.activeEpoch.epoch + 2:
      t.nextEpoch.nonce
    else:
      t.nonce
  next.activeEpoch = promoted.withLottery(stake, values)
  next.activeEpoch.powBlendDifficulty = promotedDifficulty
  next.nextEpoch = EpochState(
    epoch: newEpoch + 1, nonce: t.nonce, agedUtxoRoot: latestRoot,
    powBlendDifficulty: seedDifficulty
  ).withLottery(stake, values)
  next.blockDensity = BlockDensity.init(newEpoch, cfg.eras)
  next.txDensity = density
  ok(next)

func advanceEpochs*(
    t: EpochTracker, slot: SlotNumber, latestRoot: FieldElement,
    cfg: LedgerConfig,
): Result[EpochTracker, LedgerError] =
  ## Header pre-verification: slot monotonicity, next-epoch chase, rotation.
  ## Verify the proof against `result.activeEpoch`, then call `recordBlock`.
  if slot <= t.lastAppliedSlot:
    return err(InvalidSlot)
  var next = t
  next.nextEpoch = t.nextEpoch.updateFromLedger(
    t.nonce, latestRoot, t.lastAppliedSlot, cfg.eras)
  let newEpoch = cfg.eras.epoch_of_slot(slot).valueOr:
    return err(InvalidSlot)
  # The tracker also keeps the state of epoch `newEpoch + 1`.
  if newEpoch == high(EpochNumber):
    return err(InvalidSlot)
  if newEpoch > t.activeEpoch.epoch:
    next = ?next.rotate(newEpoch, latestRoot, cfg)
  doAssert next.activeEpoch.epoch == newEpoch, "rotation must land on the slot's epoch"
  ok(next)

proc recordBlock*(
    t: EpochTracker, slot: SlotNumber, entropyContribution: FieldElement,
    uncleSlots: openArray[SlotNumber],
): EpochTracker =
  ## Post-verification bookkeeping: roll the block's entropy into the
  ## running nonce, count the occupied slots, advance the slot cursor.
  var next = t
  next.nonce = accumulateNonce(t.nonce, entropyContribution, slot)
  next.blockDensity = t.blockDensity.markOccupied(slot, uncleSlots)
  next.lastAppliedSlot = slot
  next

func recordBlockTxs*(t: sink EpochTracker, txsInBlock: uint64): EpochTracker =
  ## Counts one applied block's transactions into the epoch totals the
  ## Blend difficulty retarget reads.
  # Every Mantle transaction counts as one. Only a block that actually
  # applies, contents included, belongs in the epoch's average.
  t.txDensity = t.txDensity.recordBlock(txsInBlock)
  t

{.pop.}
