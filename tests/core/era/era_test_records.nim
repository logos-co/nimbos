# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  stint,
  ../../../logos_chain/core/era/parameters

const
  validRecord* = EraParameters(
    version: 1,
    blend: BlendParameters(
      numBlendLayers: 1,
      minimumNetworkSize: 2,
      networkAbsorptionInRounds: 2,
      dataReplicationFactor: 0,
      messageFrequencyPerRound: Ratio(num: 1, den: 1),
      replicationFactor: 0,
      maximumReleaseDelayInRounds: 1,
      targetPeeringDegree: 4,
      verificationRatePerSecond: 156,
      edgeNodeSendDeadlineInRounds: 1,
      coreHandshakeDeadlineInRounds: u128(2),
      expectedDeliveriesPerObservationWindow: 60,
      activityThresholdSensitivity: 1),
    cryptarchia: CryptarchiaParameters(
      epochConfig: [3'u8, 3, 4],
      securityParam: 30,
      slotActivationCoeff: Ratio(num: 1, den: 20),
      learningRate: Ratio(num: 1, den: 2),
      uncleReferenceWindowInBlock: 12,
      maxUncles: 4,
      maxTransactions: 1024,
      maxTransactionsSize: 2097152,
      serviceParams: [ServiceType.bn: 2'u32],
      minStake: 1000000000,
      baseDifficulty: 19,
      targetTransactionsPerBlock: 2,
      maxStep: 2,
      dampingNum: 1,
      dampingDenOffset: 1,
      minimumDifficulty: 19,
      emaSmoothingFactor: 9,
      emaSmoothingPrecision: 10,
      targetClaimsPerBlock: 1,
      rateNum: 1,
      rateDen: 10,
      powShare: 10,
      shareDen: 100,
      slotWindow: 300),
    executionMarket: ExecutionMarketParameters(
      maxGasPerBlock: 3193460,
      feeAdjustmentRate: Ratio(num: 1, den: 8),
      emaSmoothingFactor: Ratio(num: 9, den: 10)),
    storageMarket: StorageMarketParameters(
      maxAdjustmentFactor: Ratio(num: 1, den: 8),
      emaSmoothingFactor: Ratio(num: 1, den: 2)),
    blockRewards: BlockRewardsParameters(
      stakeTarget: 3000000000'u64,
      emissionFactorScale: 120000000,
      feeAverageNumerator: 10512,
      maxEmissionPerBlock: Ratio(num: 62500, den: 657),
      blendShare: Ratio(num: 6, den: 10)),
    gasProfile: GasProfile(
      transfer: 590,
      channelConfig: 56,
      channelInscribe: 56,
      channelDeposit: 590,
      channelWithdraw: 56,
      channelTransfer: 56,
      sdpDeclare: 646,
      sdpWithdraw: 590,
      sdpActive: 590,
      leaderClaim: 580,
      claimPowReward: 1),
    time: TimeParameters(slotDurationInSeconds: 1),
    mempool: MempoolParameters(
      transactionTtlInSeconds: 3600, retirementGraceInSeconds: 600))

  # A byte vector only: the record is not valid (the gas fields exceed
  # `max_gas_per_block`), so it never goes to `validate` or `init`. Most
  # fields hold different values, so the bytes show where each field lands.
  interopRecord* = EraParameters(
    version: 1,
    blend: BlendParameters(
      numBlendLayers: 1,
      minimumNetworkSize: 2,
      networkAbsorptionInRounds: 3,
      dataReplicationFactor: 4,
      messageFrequencyPerRound: Ratio(num: 5, den: 13),
      replicationFactor: 0,
      maximumReleaseDelayInRounds: 6,
      targetPeeringDegree: 7,
      verificationRatePerSecond: 8,
      edgeNodeSendDeadlineInRounds: 9,
      coreHandshakeDeadlineInRounds: u128(10),
      expectedDeliveriesPerObservationWindow: 11,
      activityThresholdSensitivity: 12),
    cryptarchia: CryptarchiaParameters(
      epochConfig: [12'u8, 13, 14],
      securityParam: 15,
      slotActivationCoeff: Ratio(num: 16, den: 17),
      learningRate: Ratio(num: 38, den: 76),
      uncleReferenceWindowInBlock: 19,
      maxUncles: 24,
      maxTransactions: 52,
      maxTransactionsSize: 71,
      serviceParams: [ServiceType.bn: 20'u32],
      minStake: 22,
      baseDifficulty: 25,
      targetTransactionsPerBlock: 26,
      maxStep: 27,
      dampingNum: 28,
      dampingDenOffset: 29,
      minimumDifficulty: 32,
      emaSmoothingFactor: 33,
      emaSmoothingPrecision: 34,
      targetClaimsPerBlock: 35,
      rateNum: 36,
      rateDen: 37,
      powShare: 39,
      shareDen: 40,
      slotWindow: 41),
    executionMarket: ExecutionMarketParameters(
      maxGasPerBlock: 43,
      feeAdjustmentRate: Ratio(num: 44, den: 45),
      emaSmoothingFactor: Ratio(num: 46, den: 47)),
    storageMarket: StorageMarketParameters(
      maxAdjustmentFactor: Ratio(num: 48, den: 49),
      emaSmoothingFactor: Ratio(num: 50, den: 51)),
    blockRewards: BlockRewardsParameters(
      stakeTarget: 53,
      emissionFactorScale: 54,
      feeAverageNumerator: 55,
      maxEmissionPerBlock: Ratio(num: 56, den: 57),
      blendShare: Ratio(num: 58, den: 59)),
    gasProfile: GasProfile(
      transfer: 60,
      channelConfig: 61,
      channelInscribe: 62,
      channelDeposit: 63,
      channelWithdraw: 64,
      channelTransfer: 65,
      sdpDeclare: 66,
      sdpWithdraw: 67,
      sdpActive: 68,
      leaderClaim: 69,
      claimPowReward: 70),
    time: TimeParameters(slotDurationInSeconds: 42),
    mempool: MempoolParameters(
      transactionTtlInSeconds: 43, retirementGraceInSeconds: 44))

  # The 440 bytes of `interopRecord`, in lowercase hex. They come from the
  # `encode` pseudocode of Bedrock Eras, run in Python with the change of
  # lips PR #529 (`learning_rate` as a ratio), not from `encode`.
  # https://github.com/logos-co/logos-lips/pull/529
  # `learning_rate` is 38/76, not reduced, so the vector also shows that a
  # ratio is encoded as given.
  interopRecordHex* =
    # version
    "0100" &
    # blend
    "0100000000000000020000000000000003000000000000000400000000000000" &
    "050000000d000000000000000000000006000000000000000700000008000000" &
    "09000000000000000a0000000000000000000000000000000b00000000000000" &
    "0c00000000000000" &
    # cryptarchia, execution_market, storage_market, block_rewards and
    # gas_profile
    "0c0d0e0f0000001000000011000000260000004c000000130000001834004700" &
    "0000140000001600000000000000190000001a000000000000001b0000000000" &
    "00001c0000001d00000020000000210000000000000022000000000000002300" &
    "0000000000002400000000000000250000000000000027000000000000002800" &
    "00000000000029000000000000002b000000000000002c0000002d0000002e00" &
    "00002f0000003000000031000000320000003300000035000000000000003600" &
    "000000000000370000000000000038000000390000003a0000003b0000003c00" &
    "0000000000003d000000000000003e000000000000003f000000000000004000" &
    "0000000000004100000000000000420000000000000043000000000000004400" &
    "00000000000045000000000000004600000000000000" &
    # time
    "2a00000000000000" &
    # mempool
    "2b000000000000002c00000000000000"

{.pop.}
