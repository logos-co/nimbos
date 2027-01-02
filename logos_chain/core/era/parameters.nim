# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## The parameter record of an era: its types, its encoding and its validation.
## Spec: [Bedrock Eras 1.1.0](https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/bedrock-eras.md#era-parameters)

{.push raises: [], gcsafe.}

import
  std/sequtils,
  intops,
  results,
  stew/endians2,
  stint,
  ../mantle/primitives

from ../utils import Ratio

export UInt128, primitives, Ratio

type
  EpochSchedule* = object
    ## Epoch-phase multipliers over the base period ⌊k/f⌋ (mainnet 3/3/4).
    basePeriodLength*: uint64 ## ⌊k/f⌋
    stakeDistributionStabilization*: uint64
    nonceBuffer*: uint64
    nonceStabilization*: uint64

  BlendParameters* = object
    numBlendLayers*: uint64
    minimumNetworkSize*: uint64
    networkAbsorptionInRounds*: uint64
    dataReplicationFactor*: uint64
    messageFrequencyPerRound*: Ratio
    replicationFactor*: uint64
    maximumReleaseDelayInRounds*: uint64
    targetPeeringDegree*: uint32
    verificationRatePerSecond*: uint32
    edgeNodeSendDeadlineInRounds*: uint64
    coreHandshakeDeadlineInRounds*: UInt128
    expectedDeliveriesPerObservationWindow*: uint64
    activityThresholdSensitivity*: uint64

  CryptarchiaParameters* = object
    epochConfig*: array[3, uint8]
    securityParam*: uint32
    slotActivationCoeff*: Ratio
    learningRate*: Ratio
      # A ratio, not `binary64`: follows lips PR #529,
      # https://github.com/logos-co/logos-lips/pull/529
    uncleReferenceWindowInBlock*: uint32
    maxUncles*: uint8
    maxTransactions*: uint16
    maxTransactionsSize*: uint32
    serviceParams*: array[ServiceType, uint32]
      ## The `inactivity_period` of each service type.
    minStake*: uint64
      ## The `threshold` of the minimum stake.
    baseDifficulty*: uint32
    targetTransactionsPerBlock*: uint64
    maxStep*: uint64
    dampingNum*: uint32
    dampingDenOffset*: uint32
    minimumDifficulty*: uint32
    emaSmoothingFactor*: uint64
    emaSmoothingPrecision*: uint64
    targetClaimsPerBlock*: uint64
    rateNum*: uint64
    rateDen*: uint64
    powShare*: uint64
    shareDen*: uint64
    slotWindow*: uint64

  ExecutionMarketParameters* = object
    maxGasPerBlock*: uint64
    feeAdjustmentRate*: Ratio
    emaSmoothingFactor*: Ratio

  StorageMarketParameters* = object
    maxAdjustmentFactor*: Ratio
    emaSmoothingFactor*: Ratio

  BlockRewardsParameters* = object
    stakeTarget*: uint64
    emissionFactorScale*: uint64
    feeAverageNumerator*: uint64
    maxEmissionPerBlock*: Ratio
    blendShare*: Ratio

  GasProfile* = object
    transfer*: uint64
    channelConfig*: uint64
    channelInscribe*: uint64
    channelDeposit*: uint64
    channelWithdraw*: uint64
    channelTransfer*: uint64
    sdpDeclare*: uint64
    sdpWithdraw*: uint64
    sdpActive*: uint64
    leaderClaim*: uint64
    claimPowReward*: uint64

  TimeParameters* = object
    slotDurationInSeconds*: uint64

  MempoolParameters* = object
    transactionTtlInSeconds*: uint64
    retirementGraceInSeconds*: uint64

  EraParameters* = object
    ## The parameter record of one era.
    version*: uint16
    blend*: BlendParameters
    cryptarchia*: CryptarchiaParameters
    executionMarket*: ExecutionMarketParameters
    storageMarket*: StorageMarketParameters
    blockRewards*: BlockRewardsParameters
    gasProfile*: GasProfile
    time*: TimeParameters
    mempool*: MempoolParameters

  ParameterError* {.pure.} = enum
    UnsupportedVersion
    ZeroDenominator
    InvalidLearningRate
    ZeroActivationOrSlotLength
    ZeroEpochPhase
    EpochLengthOverflow
    ActivationCoeffOutOfRange
    ZeroGenerationWindow
    ZeroMaxTransactions
    NonZeroReplicationFactor
    ZeroExpectedDeliveries
    InvalidGasLimits
    FractionOutOfRange
    ZeroEmissionFactorScale
    InvalidPowParameters
    ZeroMempoolTime
    EmaFactorNotBelowPrecision
    RewardCapOutOfRange
    ZeroCoverTraffic
    InvalidBlendDamping
    BlendBaseOutOfRange

const
  MaxBlendDamping* = 4'u64
    ## The largest `BLEND_DAMPING_DEN`, from lips PR #599.
  MaxBlendBaseShift = 237'u32
    ## The largest `base_difficulty` that gives a base of at least 2^16.

# `j` is the field `base_difficulty`; the base is ⌊p / 2^j⌋.
static:
  doAssert Bn254POrder shr int(MaxBlendBaseShift) >= 1.u256 shl 16
  doAssert Bn254POrder shr int(MaxBlendBaseShift + 1) < 1.u256 shl 16

func put(o: var seq[byte], x: SomeEndianInt) =
  o.add(x.toBytesLE)

func put(o: var seq[byte], x: UInt128) =
  o.add(x.toBytesLE)

func put(o: var seq[byte], phases: array[3, uint8]) =
  o.add(phases)

func put(o: var seq[byte], serviceParams: array[ServiceType, uint32]) =
  for inactivityPeriod in serviceParams:
    o.put(inactivityPeriod)

func put(
    o: var seq[byte],
    x: EraParameters | BlendParameters | CryptarchiaParameters |
       ExecutionMarketParameters | StorageMarketParameters |
       BlockRewardsParameters | GasProfile | TimeParameters |
       MempoolParameters | Ratio) =
  # The fields of each record type are declared in the order of the spec
  # table, so the declaration order is the encoding order.
  for v in x.fields:
    o.put(v)

func encode*(p: EraParameters): seq[byte] =
  ## The canonical encoding of a valid record.
  # A version-1 record encodes to 440 bytes.
  var o = newSeqOfCap[byte](440)
  o.put(p)
  o

func slotsForBlocks*(blocks: uint32, f: Ratio): uint64 =
  ## ⌊blocks/f⌋, the expected slots to produce `blocks` blocks at rate `f`.
  doAssert f.num > 0 and f.den > 0
  uint64(blocks) * f.den div f.num

func blocksForSlots*(slots: uint64, f: Ratio): uint64 =
  ## ⌊slots·f⌋, the expected blocks in `slots` slots at rate `f`.
  # The first term counts the whole multiples of `f.den`. The second term
  # counts the remainder. This form is exact. The second product is below
  # 2^64, because both parts of `f` are `uint32`. The first product is at
  # most `slots`, because the era record rules make `f` less than 1.
  doAssert f.den > 0
  slots div f.den * f.num + slots mod f.den * f.num div f.den

func epochSchedule*(c: CryptarchiaParameters): EpochSchedule =
  ## The phase lengths of an epoch of the era of `c`.
  EpochSchedule(
    basePeriodLength: slotsForBlocks(c.securityParam, c.slotActivationCoeff),
    stakeDistributionStabilization: uint64(c.epochConfig[0]),
    nonceBuffer: uint64(c.epochConfig[1]),
    nonceStabilization: uint64(c.epochConfig[2]))

func phaseSum(s: EpochSchedule): uint64 =
  s.stakeDistributionStabilization + s.nonceBuffer + s.nonceStabilization

func epochLength*(s: EpochSchedule): uint64 =
  ## The number of slots in an epoch. `validate` makes sure that it fits.
  s.phaseSum * s.basePeriodLength

func nonceContributionPeriod*(s: EpochSchedule): uint64 =
  ## Stake-distribution + buffer phases; also the TSI observation window.
  (s.stakeDistributionStabilization + s.nonceBuffer) * s.basePeriodLength

func isProperFraction(r: Ratio): bool =
  r.num > 0 and r.num < r.den

func gasTarget*(p: ExecutionMarketParameters): uint64 =
  ## `G_target`: half of `G_max`, rounded down.
  # `validate` makes `G_max` at least 2, so `G_target` is at least 1.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/execution-market.md#notation
  p.maxGasPerBlock div 2

func maxOperationDataSize*(c: CryptarchiaParameters): uint32 =
  ## `MAX_OPERATION_DATA_SIZE`: ⌊7 · `max_transactions_size` / 8⌋ bytes.
  # The product has 35 bits. Thus, the function calculates it in `uint64`.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/mantle-transaction-encoding.md#channel-operations
  uint32(7 * uint64(c.maxTransactionsSize) div 8)

func rewardTargetCap*(c: CryptarchiaParameters): UInt256 =
  ## `REWARD_TARGET_CAP`: the field modulus shifted right by `minimum_difficulty`.
  if c.minimumDifficulty >= 256:
    0.u256
  else:
    Bn254POrder shr int(c.minimumDifficulty)

func rewardTargetFloor*(c: CryptarchiaParameters): uint64 =
  ## `REWARD_TARGET_FLOOR`: max(1, ceil(F / (P - F))). Requires `F < P`.
  # ceil(F / d) is (F + d - 1) div d. With d = P - F the dividend is P - 1,
  # so no sum can overflow.
  let
    f = c.emaSmoothingFactor
    p = c.emaSmoothingPrecision
  max(1'u64, (p - 1) div (p - f))

func validate*(p: EraParameters): Result[void, ParameterError] =
  ## Ok when the record meets the rules of the spec for one era.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/bedrock-eras.md#era-parameters
  template c: CryptarchiaParameters = p.cryptarchia
  template f: Ratio = c.slotActivationCoeff
  template g: GasProfile = p.gasProfile
  let maxGas = p.executionMarket.maxGasPerBlock

  # `encode`: "This document defines version 1 only."
  if p.version != 1:
    return err(ParameterError.UnsupportedVersion)

  # `ratio`: "assert r.den != 0".
  if [p.blend.messageFrequencyPerRound, f, c.learningRate,
      p.executionMarket.feeAdjustmentRate,
      p.executionMarket.emaSmoothingFactor,
      p.storageMarket.maxAdjustmentFactor,
      p.storageMarket.emaSmoothingFactor,
      p.blockRewards.maxEmissionPerBlock, p.blockRewards.blendShare].anyIt(
        it.den == 0):
    return err(ParameterError.ZeroDenominator)

  # "`learning_rate` is above 0 and at most 2", from lips PR #529:
  # https://github.com/logos-co/logos-lips/pull/529
  # `uint64`, because `2 × den` does not fit `uint32` for `den >= 2^31`.
  if c.learningRate.num == 0 or
      uint64(c.learningRate.num) > 2 * uint64(c.learningRate.den):
    return err(ParameterError.InvalidLearningRate)

  # "the numerator of `slot_activation_coeff` and the slot length are at
  # least 1".
  if f.num == 0 or p.time.slotDurationInSeconds == 0:
    return err(ParameterError.ZeroActivationOrSlotLength)

  # "each entry of `epoch_config` is at least 1".
  if c.epochConfig.anyIt(it == 0):
    return err(ParameterError.ZeroEpochPhase)

  # "the sum of the entries of `epoch_config` times ⌊k/f⌋ is below 2^64", from
  # lips PR #529: https://github.com/logos-co/logos-lips/pull/529
  # Without the lower bound on `f`, this product can wrap `uint64`.
  let
    s = c.epochSchedule
    epochLength = wideningMul(s.phaseSum, s.basePeriodLength)
  if epochLength.hi != 0:
    return err(ParameterError.EpochLengthOverflow)

  # "`slot_activation_coeff` is below 1". lips PR #529 drops the
  # lower bound 1/PRECISION: https://github.com/logos-co/logos-lips/pull/529
  if f.num >= f.den:
    return err(ParameterError.ActivationCoeffOutOfRange)

  # "⌊k/(4f)⌋ is at least 1". ⌊⌊k/f⌋/4⌋ is the same value.
  if s.basePeriodLength div 4 == 0:
    return err(ParameterError.ZeroGenerationWindow)

  # "`max_transactions` is at least 1".
  if c.maxTransactions == 0:
    return err(ParameterError.ZeroMaxTransactions)

  # "`replication_factor` is 0".
  if p.blend.replicationFactor != 0:
    return err(ParameterError.NonZeroReplicationFactor)

  # "`expected_deliveries_per_observation_window` is at least 1".
  if p.blend.expectedDeliveriesPerObservationWindow == 0:
    return err(ParameterError.ZeroExpectedDeliveries)

  # "`max_gas_per_block` is at least 2 ... Each field of `gas_profile` is at
  # most `max_gas_per_block`".
  if maxGas < 2:
    return err(ParameterError.InvalidGasLimits)
  if [g.transfer, g.channelConfig, g.channelInscribe, g.channelDeposit,
      g.channelWithdraw, g.channelTransfer, g.sdpDeclare, g.sdpWithdraw,
      g.sdpActive, g.leaderClaim, g.claimPowReward].anyIt(it > maxGas):
    return err(ParameterError.InvalidGasLimits)

  # "the ratios of `execution_market` and `storage_market` and `blend_share`
  # lie strictly between 0 and 1".
  if not [p.executionMarket.feeAdjustmentRate,
          p.executionMarket.emaSmoothingFactor,
          p.storageMarket.maxAdjustmentFactor,
          p.storageMarket.emaSmoothingFactor,
          p.blockRewards.blendShare].allIt(it.isProperFraction):
    return err(ParameterError.FractionOutOfRange)

  # "`emission_factor_scale` is at least 1".
  if p.blockRewards.emissionFactorScale == 0:
    return err(ParameterError.ZeroEmissionFactorScale)

  # "`rate_den`, `share_den`, `target_claims_per_block`, `max_step` and
  # `target_transactions_per_block` are at least 1, and `pow_share` is at most
  # `share_den`".
  if c.rateDen == 0 or c.shareDen == 0 or c.targetClaimsPerBlock == 0 or
      c.maxStep == 0 or c.targetTransactionsPerBlock == 0 or
      c.powShare > c.shareDen:
    return err(ParameterError.InvalidPowParameters)

  # lips PR #599 makes the five checks below rules of the era
  # record: https://github.com/logos-co/logos-lips/pull/599

  # Proof of Work, Parameters: "F < P". The pull request states it as
  # "`EMA_SMOOTHING_FACTOR` must be below `EMA_SMOOTHING_PRECISION`."
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/proof-of-work.md#parameters
  # The reward floor divides by P - F, so this check comes first.
  if c.emaSmoothingFactor >= c.emaSmoothingPrecision:
    return err(ParameterError.EmaFactorNotBelowPrecision)

  # "`REWARD_TARGET_CAP` must be above `REWARD_TARGET_FLOOR` and at most
  # p - 1".
  let cap = c.rewardTargetCap
  if cap <= c.rewardTargetFloor.u256 or cap >= Bn254POrder:
    return err(ParameterError.RewardCapOutOfRange)

  # Core Quota: "The parameters must additionally satisfy C · β_max > 0."
  # C is the rounds of an epoch times `message_frequency_per_round`. The
  # rounds of an epoch are its slots, and the rule on `epoch_config` makes
  # them at least 1.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/blend-protocol.md#core-quota
  if p.blend.numBlendLayers == 0 or p.blend.messageFrequencyPerRound.num == 0:
    return err(ParameterError.ZeroCoverTraffic)

  # "`BLEND_DAMPING_NUM` must be at least 1, and `BLEND_DAMPING_DEN` at
  # least `BLEND_DAMPING_NUM` and at most 4". The record holds
  # `BLEND_DAMPING_DEN` minus `BLEND_DAMPING_NUM`. The sum is `uint64`, so
  # it does not wrap.
  if c.dampingNum == 0 or
      uint64(c.dampingNum) + uint64(c.dampingDenOffset) > MaxBlendDamping:
    return err(ParameterError.InvalidBlendDamping)

  # "`BLEND_DIFFICULTY_BASE` must be at least 2^16 and at most p − 1". The
  # base ⌊p / 2^j⌋ is at most p - 1 for `j` of 1 or more.
  if c.baseDifficulty == 0 or c.baseDifficulty > MaxBlendBaseShift:
    return err(ParameterError.BlendBaseOutOfRange)

  # "`transaction_ttl_in_seconds` and `retirement_grace_in_seconds` are at
  # least 1".
  if p.mempool.transactionTtlInSeconds == 0 or
      p.mempool.retirementGraceInSeconds == 0:
    return err(ParameterError.ZeroMempoolTime)

  ok()

{.pop.}
