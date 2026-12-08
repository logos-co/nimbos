# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Reads an era schedule from YAML.
## Spec: [Bedrock Eras 1.1.0](https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/bedrock-eras.md#era-schedule)

{.push raises: [], gcsafe.}

import
  std/[algorithm, strutils, tables, typetraits],
  results,
  stint,
  yaml/[data, dom],
  ../core/era/[parameters, schedule],
  ../core/mantle/primitives,
  ./deployment_settings_helpers

export schedule, dom

func reqUInt(
    root: YamlNode, path: openArray[string], T: type SomeUnsignedInt
): Result[T, string] =
  let v = ? reqUInt64(root, path)
  if v > uint64(high(T)):
    return err(
      "deployment-settings: " & path.join(".") & " exceeds " &
      $(8 * sizeof(T)) & " bits: " & $v)
  ok(T(v))

func reqUInt128(root: YamlNode, path: openArray[string]): Result[UInt128, string] =
  const maxText = "340282366920938463463374607431768211455" # 2^128 - 1
  let s = ? reqScalar(root, path)
  # The stint parser wraps on overflow, reads "" as 0, skips spaces and
  # asserts on a radix prefix. Accept only decimal digits up to 2^128 - 1.
  if s.len > 0 and s.allCharsInSet(Digits) and
      (s.len < maxText.len or (s.len == maxText.len and s <= maxText)):
    try:
      return ok(parse(s, UInt128))
    except ValueError:
      discard
  err("deployment-settings: expected an integer below 2^128 at " & path.join("."))

func reqRatio(root: YamlNode, path: seq[string]): Result[Ratio, string] =
  ok(Ratio(
    num: ? reqUInt32(root, path & "numerator"),
    den: ? reqUInt32(root, path & "denominator")))

func reqServiceParams(
    root: YamlNode, path: seq[string]
): Result[array[ServiceType, uint32], string] =
  let node = yamlGetPathNode(root, path).valueOr:
    return err("deployment-settings: missing " & path.join("."))
  if node.kind != ySequence or node.len != ServiceType.enumLen:
    return err(
      "deployment-settings: expected " & $ServiceType.enumLen &
      " entries at " & path.join("."))
  var serviceParams: array[ServiceType, uint32]
  for t in ServiceType:
    # Entry i belongs to the service type whose byte is i.
    serviceParams[t] = reqUInt32(node[ord(t)], ["inactivity_period"]).valueOr:
      return err(error & " in " & path.join(".") & "[" & $ord(t) & "]")
  ok(serviceParams)

func reqRecord(root: YamlNode, path: seq[string]): Result[EraParameters, string] =
  let
    common = path & "blend" & "common"
    core = path & "blend" & "core"
    cover = core & "scheduler" & "cover"
    delayer = core & "scheduler" & "delayer"
    c = path & "cryptarchia"
    epochConfig = c & "epoch_config"
    blendPow = c & "pow_config" & "blend"
    rewardPow = c & "pow_config" & "reward"
    sdp = c & "sdp_config"
    execution = c & "execution_market"
    storage = c & "storage_market"
    rewards = c & "block_rewards"
    gas = c & "gas_profile"
  ok(EraParameters(
    version: 1,
    blend: BlendParameters(
      numBlendLayers: ? reqUInt64(root, common & "num_blend_layers"),
      minimumNetworkSize: ? reqUInt64(root, common & "minimum_network_size"),
      networkAbsorptionInRounds:
        ? reqUInt64(root, common & "network_absorption_in_rounds"),
      dataReplicationFactor:
        ? reqUInt64(root, common & "data_replication_factor"),
      messageFrequencyPerRound:
        ? reqRatio(root, cover & "message_frequency_per_round"),
      replicationFactor: ? reqUInt64(root, cover & "replication_factor"),
      maximumReleaseDelayInRounds:
        ? reqUInt64(root, delayer & "maximum_release_delay_in_rounds"),
      targetPeeringDegree: ? reqUInt32(root, core & "target_peering_degree"),
      verificationRatePerSecond:
        ? reqUInt32(root, core & "verification_rate_per_second"),
      edgeNodeSendDeadlineInRounds:
        ? reqUInt64(root, core & "edge_node_send_deadline_in_rounds"),
      coreHandshakeDeadlineInRounds:
        ? reqUInt128(root, core & "core_handshake_deadline_in_rounds"),
      expectedDeliveriesPerObservationWindow:
        ? reqUInt64(root, core & "expected_deliveries_per_observation_window"),
      activityThresholdSensitivity:
        ? reqUInt64(root, core & "activity_threshold_sensitivity")),
    cryptarchia: CryptarchiaParameters(
      epochConfig: [
        ? reqUInt(root, epochConfig & "epoch_stake_distribution_stabilization", uint8),
        ? reqUInt(root, epochConfig & "epoch_period_nonce_buffer", uint8),
        ? reqUInt(root, epochConfig & "epoch_period_nonce_stabilization", uint8)],
      securityParam: ? reqUInt32(root, c & "security_param"),
      slotActivationCoeff: ? reqRatio(root, c & "slot_activation_coeff"),
      learningRate: ? reqFloat(root, c & "learning_rate"),
      uncleReferenceWindowInBlock:
        ? reqUInt32(root, c & "uncle_reference_window_in_block"),
      maxUncles: ? reqUInt(root, c & "max_uncles", uint8),
      maxTransactions: ? reqUInt(root, c & "max_transactions", uint16),
      maxTransactionsSize: ? reqUInt32(root, c & "max_transactions_size"),
      serviceParams: ? reqServiceParams(root, sdp & "service_params"),
      minStake: ? reqUInt64(root, sdp & "min_stake" & "threshold"),
      baseDifficulty: ? reqUInt32(root, blendPow & "base_difficulty"),
      targetTransactionsPerBlock:
        ? reqUInt64(root, blendPow & "target_transactions_per_block"),
      maxStep: ? reqUInt64(root, blendPow & "max_step"),
      dampingNum: ? reqUInt32(root, blendPow & "damping_num"),
      dampingDenOffset: ? reqUInt32(root, blendPow & "damping_den_offset"),
      minimumDifficulty: ? reqUInt32(root, rewardPow & "minimum_difficulty"),
      emaSmoothingFactor: ? reqUInt64(root, rewardPow & "ema_smoothing_factor"),
      emaSmoothingPrecision:
        ? reqUInt64(root, rewardPow & "ema_smoothing_precision"),
      targetClaimsPerBlock:
        ? reqUInt64(root, rewardPow & "target_claims_per_block"),
      rateNum: ? reqUInt64(root, rewardPow & "rate_num"),
      rateDen: ? reqUInt64(root, rewardPow & "rate_den"),
      powShare: ? reqUInt64(root, rewardPow & "pow_share"),
      shareDen: ? reqUInt64(root, rewardPow & "share_den"),
      slotWindow: ? reqUInt64(root, rewardPow & "slot_window")),
    executionMarket: ExecutionMarketParameters(
      maxGasPerBlock: ? reqUInt64(root, execution & "max_gas_per_block"),
      feeAdjustmentRate: ? reqRatio(root, execution & "fee_adjustment_rate"),
      emaSmoothingFactor: ? reqRatio(root, execution & "ema_smoothing_factor")),
    storageMarket: StorageMarketParameters(
      maxAdjustmentFactor: ? reqRatio(root, storage & "max_adjustment_factor"),
      emaSmoothingFactor: ? reqRatio(root, storage & "ema_smoothing_factor")),
    blockRewards: BlockRewardsParameters(
      stakeTarget: ? reqUInt64(root, rewards & "stake_target"),
      emissionFactorScale: ? reqUInt64(root, rewards & "emission_factor_scale"),
      feeAverageNumerator: ? reqUInt64(root, rewards & "fee_average_numerator"),
      maxEmissionPerBlock: ? reqRatio(root, rewards & "max_emission_per_block"),
      blendShare: ? reqRatio(root, rewards & "blend_share")),
    gasProfile: GasProfile(
      transfer: ? reqUInt64(root, gas & "transfer"),
      channelConfig: ? reqUInt64(root, gas & "channel_config"),
      channelInscribe: ? reqUInt64(root, gas & "channel_inscribe"),
      channelDeposit: ? reqUInt64(root, gas & "channel_deposit"),
      channelWithdraw: ? reqUInt64(root, gas & "channel_withdraw"),
      channelTransfer: ? reqUInt64(root, gas & "channel_transfer"),
      sdpDeclare: ? reqUInt64(root, gas & "sdp_declare"),
      sdpWithdraw: ? reqUInt64(root, gas & "sdp_withdraw"),
      sdpActive: ? reqUInt64(root, gas & "sdp_active"),
      leaderClaim: ? reqUInt64(root, gas & "leader_claim"),
      claimPowReward: ? reqUInt64(root, gas & "claim_pow_reward")),
    time: TimeParameters(
      slotDurationInSeconds:
        ? reqUInt64(root, path & "time" & "slot_duration_in_seconds")),
    mempool: MempoolParameters(
      transactionTtlInSeconds:
        ? reqUInt64(root, path & "mempool" & "transaction_ttl_in_seconds"),
      retirementGraceInSeconds:
        ? reqUInt64(root, path & "mempool" & "retirement_grace_in_seconds"))))

func parseEraSchedule*(root: YamlNode): Result[seq[EraEntry], string] =
  ## The entries of the `eras` mapping of `root`, sorted by first epoch.
  let eras = yamlGetPathNode(root, ["eras"]).valueOr:
    return err("deployment-settings: missing eras")
  if eras.kind != yMapping:
    return err("deployment-settings: expected a mapping at eras")
  var entries = newSeqOfCap[EraEntry](eras.len)
  for key, value in eras.fields:
    if key.kind != yScalar:
      return err("deployment-settings: expected an epoch number key in eras")
    let path = @["eras", key.content]
    if $value.tag != "!V1":
      return err("deployment-settings: expected tag !V1 at " & path.join("."))
    let epoch =
      try:
        parseBiggestUInt(key.content)
      except ValueError:
        return err(
          "deployment-settings: expected an epoch number at " & path.join("."))
    if epoch > uint64(high(EpochNumber)):
      return err("deployment-settings: " & path.join(".") & " exceeds 32 bits")
    let record = ? reqRecord(root, path)
    entries.add((EpochNumber(epoch), record))
  entries.sort(func(a, b: EraEntry): int = cmp(a.firstEpoch, b.firstEpoch))
  ok(entries)

{.pop.}
