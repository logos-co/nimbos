# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  unittest2,
  results,
  stew/byteutils,
  ../../../logos_chain/core/era/parameters,
  ./era_test_records

suite "core/era/parameters":
  test "slotsForBlocks is ⌊blocks/f⌋ for every deployment":
    check:
      slotsForBlocks(5, Ratio(num: 1, den: 2)) == 10
      slotsForBlocks(2160, Ratio(num: 1, den: 30)) == 64800 # mainnet
      slotsForBlocks(30, Ratio(num: 1, den: 20)) == 600 # devnet
      slotsForBlocks(30, Ratio(num: 1, den: 10)) == 300 # standalone

  # Fails on a wrong field order, width or endianness.
  test "maxOperationDataSize is 1,835,008 bytes for 2 MiB of transactions":
    check:
      validRecord.cryptarchia.maxTransactionsSize == 2_097_152'u32
      validRecord.cryptarchia.maxOperationDataSize == 1_835_008'u32

  test "encode writes the known 440 bytes":
    check encode(interopRecord).toHex == interopRecordHex

  # Each test below breaks one rule of `validRecord`. It fails when the rule
  # is missing.
  test "validate rejects version 2":
    var p = validRecord
    p.version = 2
    check validate(p).error == ParameterError.UnsupportedVersion

  test "validate rejects a zero denominator":
    # `max_emission_per_block` has no other rule, so only the ratio rule
    # catches it.
    var p = validRecord
    p.blockRewards.maxEmissionPerBlock.den = 0
    check validate(p).error == ParameterError.ZeroDenominator

  test "validate rejects a learning rate of 0 or above 2":
    var p = validRecord
    p.cryptarchia.learningRate = Ratio(num: 0, den: 1)
    check validate(p).error == ParameterError.InvalidLearningRate
    p.cryptarchia.learningRate = Ratio(num: 201, den: 100)
    check validate(p).error == ParameterError.InvalidLearningRate

  test "validate accepts a learning rate of 2":
    var p = validRecord
    p.cryptarchia.learningRate = Ratio(num: 2, den: 1)
    check validate(p).isOk
    # `2 × den` does not fit `uint32` here, so a `uint32` check rejects it.
    p.cryptarchia.learningRate = Ratio(num: uint32.high, den: 1'u32 shl 31)
    check validate(p).isOk

  test "validate rejects a zero slot length":
    var p = validRecord
    p.time.slotDurationInSeconds = 0
    check validate(p).error == ParameterError.ZeroActivationOrSlotLength

  test "validate rejects a zero epoch phase":
    var p = validRecord
    p.cryptarchia.epochConfig[1] = 0
    check validate(p).error == ParameterError.ZeroEpochPhase

  test "validate rejects an epoch length past uint64":
    # 4 × (2^31 × 2^31 div 1) = 2^64.
    var p = validRecord
    p.cryptarchia.epochConfig = [1'u8, 1, 2]
    p.cryptarchia.securityParam = 1'u32 shl 31
    p.cryptarchia.slotActivationCoeff = Ratio(num: 1, den: 1'u32 shl 31)
    check validate(p).error == ParameterError.EpochLengthOverflow

  test "validate rejects an activation coefficient of 1":
    var p = validRecord
    p.cryptarchia.slotActivationCoeff = Ratio(num: 20, den: 20)
    check validate(p).error == ParameterError.ActivationCoeffOutOfRange

  test "validate rejects floor(k / (4f)) = 0":
    # k = 1 and f = 1/2: k / f = 2, but k / (4f) = 1/2, which floors to 0.
    var p = validRecord
    p.cryptarchia.securityParam = 1
    p.cryptarchia.slotActivationCoeff = Ratio(num: 1, den: 2)
    check validate(p).error == ParameterError.ZeroGenerationWindow

  test "validate rejects zero max transactions":
    var p = validRecord
    p.cryptarchia.maxTransactions = 0
    check validate(p).error == ParameterError.ZeroMaxTransactions

  test "validate rejects a non-zero replication factor":
    var p = validRecord
    p.blend.replicationFactor = 1
    check validate(p).error == ParameterError.NonZeroReplicationFactor

  test "validate rejects zero expected deliveries":
    var p = validRecord
    p.blend.expectedDeliveriesPerObservationWindow = 0
    check validate(p).error == ParameterError.ZeroExpectedDeliveries

  test "validate rejects a gas field above max_gas_per_block":
    var p = validRecord
    p.gasProfile.claimPowReward = 3193461
    check validate(p).error == ParameterError.InvalidGasLimits

  test "validate rejects a blend share of 1":
    var p = validRecord
    p.blockRewards.blendShare = Ratio(num: 10, den: 10)
    check validate(p).error == ParameterError.FractionOutOfRange

  test "validate rejects a zero emission factor scale":
    var p = validRecord
    p.blockRewards.emissionFactorScale = 0
    check validate(p).error == ParameterError.ZeroEmissionFactorScale

  test "validate rejects pow_share above share_den":
    var p = validRecord
    p.cryptarchia.powShare = 101
    check validate(p).error == ParameterError.InvalidPowParameters

  test "validate rejects a zero retirement grace":
    var p = validRecord
    p.mempool.retirementGraceInSeconds = 0
    check validate(p).error == ParameterError.ZeroMempoolTime

  test "validate rejects F = P":
    var p = validRecord
    p.cryptarchia.emaSmoothingFactor = 10
    check validate(p).error == ParameterError.EmaFactorNotBelowPrecision

  test "validate rejects a reward cap at or below the floor or above p - 1":
    var p = validRecord
    # p shr 251 is 6, at or below the floor of 9.
    p.cryptarchia.minimumDifficulty = 251
    check validate(p).error == ParameterError.RewardCapOutOfRange
    # A shift of 0 gives the cap p, above p - 1.
    p.cryptarchia.minimumDifficulty = 0
    check validate(p).error == ParameterError.RewardCapOutOfRange

  test "validate rejects C · β_max = 0":
    var p = validRecord
    p.blend.messageFrequencyPerRound.num = 0
    check validate(p).error == ParameterError.ZeroCoverTraffic
    p = validRecord
    p.blend.numBlendLayers = 0
    check validate(p).error == ParameterError.ZeroCoverTraffic

  test "validate rejects a damping numerator of 0":
    var p = validRecord
    p.cryptarchia.dampingNum = 0
    check validate(p).error == ParameterError.InvalidBlendDamping

  # Fails when the sum is `uint32`: 1 + (2^32 - 1) wraps to 0.
  test "validate accepts a damping denominator of 4 and rejects 5":
    var p = validRecord
    p.cryptarchia.dampingDenOffset = 3
    check validate(p).isOk
    p.cryptarchia.dampingDenOffset = 4
    check validate(p).error == ParameterError.InvalidBlendDamping
    p.cryptarchia.dampingDenOffset = uint32.high
    check validate(p).error == ParameterError.InvalidBlendDamping

  test "validate accepts a base shift of 237 and rejects 0 and 238":
    var p = validRecord
    p.cryptarchia.baseDifficulty = 237
    check validate(p).isOk
    p.cryptarchia.baseDifficulty = 0
    check validate(p).error == ParameterError.BlendBaseOutOfRange
    p.cryptarchia.baseDifficulty = 238
    check validate(p).error == ParameterError.BlendBaseOutOfRange

  test "rewardTargetFloor is 1 without smoothing":
    # max(1, ceil(0 / 10)) = 1.
    var c: CryptarchiaParameters
    c.emaSmoothingPrecision = 10
    check c.rewardTargetFloor == 1'u64

{.pop.}
