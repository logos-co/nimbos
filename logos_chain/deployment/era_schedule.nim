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

export schedule

func reqUInt128(node: YamlNode, path: openArray[string]): Result[UInt128, string] =
  let n = yamlGetPathNode(node, path).valueOr:
    return err("deployment-settings: missing " & path.join("."))
  let v = n.parseDecimal(UInt128).valueOr:
    return err(
      "deployment-settings: expected an integer below 2^128 at " & path.join("."))
  ok(v)

func reqRatio(node: YamlNode, path: seq[string]): Result[Ratio, string] =
  ok(Ratio(
    num: ? reqUInt32(node, path & "numerator"),
    den: ? reqUInt32(node, path & "denominator")))

func reqServiceParams(
    record: YamlNode, path: seq[string]
): Result[array[ServiceType, uint32], string] =
  let node = yamlGetPathNode(record, path).valueOr:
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

func reqRecord(record: YamlNode): Result[EraParameters, string] =
  ## The record of the `!V1` node `record`. Error paths start at `record`.
  let
    common = @["blend", "common"]
    core = @["blend", "core"]
    cover = core & "scheduler" & "cover"
    delayer = core & "scheduler" & "delayer"
    c = @["cryptarchia"]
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
      numBlendLayers: ? reqUInt64(record, common & "num_blend_layers"),
      minimumNetworkSize: ? reqUInt64(record, common & "minimum_network_size"),
      networkAbsorptionInRounds:
        ? reqUInt64(record, common & "network_absorption_in_rounds"),
      dataReplicationFactor:
        ? reqUInt64(record, common & "data_replication_factor"),
      messageFrequencyPerRound:
        ? reqRatio(record, cover & "message_frequency_per_round"),
      replicationFactor: ? reqUInt64(record, cover & "replication_factor"),
      maximumReleaseDelayInRounds:
        ? reqUInt64(record, delayer & "maximum_release_delay_in_rounds"),
      targetPeeringDegree: ? reqUInt32(record, core & "target_peering_degree"),
      verificationRatePerSecond:
        ? reqUInt32(record, core & "verification_rate_per_second"),
      edgeNodeSendDeadlineInRounds:
        ? reqUInt64(record, core & "edge_node_send_deadline_in_rounds"),
      coreHandshakeDeadlineInRounds:
        ? reqUInt128(record, core & "core_handshake_deadline_in_rounds"),
      expectedDeliveriesPerObservationWindow:
        ? reqUInt64(record, core & "expected_deliveries_per_observation_window"),
      activityThresholdSensitivity:
        ? reqUInt64(record, core & "activity_threshold_sensitivity")),
    cryptarchia: CryptarchiaParameters(
      epochConfig: [
        ? reqUInt(record, epochConfig & "epoch_stake_distribution_stabilization", uint8),
        ? reqUInt(record, epochConfig & "epoch_period_nonce_buffer", uint8),
        ? reqUInt(record, epochConfig & "epoch_period_nonce_stabilization", uint8)],
      securityParam: ? reqUInt32(record, c & "security_param"),
      slotActivationCoeff: ? reqRatio(record, c & "slot_activation_coeff"),
      learningRate: ? reqRatio(record, c & "learning_rate"),
      uncleReferenceWindowInBlock:
        ? reqUInt32(record, c & "uncle_reference_window_in_block"),
      maxUncles: ? reqUInt(record, c & "max_uncles", uint8),
      maxTransactions: ? reqUInt(record, c & "max_transactions", uint16),
      maxTransactionsSize: ? reqUInt32(record, c & "max_transactions_size"),
      serviceParams: ? reqServiceParams(record, sdp & "service_params"),
      minStake: ? reqUInt64(record, sdp & "min_stake" & "threshold"),
      baseDifficulty: ? reqUInt32(record, blendPow & "base_difficulty"),
      targetTransactionsPerBlock:
        ? reqUInt64(record, blendPow & "target_transactions_per_block"),
      maxStep: ? reqUInt64(record, blendPow & "max_step"),
      dampingNum: ? reqUInt32(record, blendPow & "damping_num"),
      dampingDenOffset: ? reqUInt32(record, blendPow & "damping_den_offset"),
      minimumDifficulty: ? reqUInt32(record, rewardPow & "minimum_difficulty"),
      emaSmoothingFactor: ? reqUInt64(record, rewardPow & "ema_smoothing_factor"),
      emaSmoothingPrecision:
        ? reqUInt64(record, rewardPow & "ema_smoothing_precision"),
      targetClaimsPerBlock:
        ? reqUInt64(record, rewardPow & "target_claims_per_block"),
      rateNum: ? reqUInt64(record, rewardPow & "rate_num"),
      rateDen: ? reqUInt64(record, rewardPow & "rate_den"),
      powShare: ? reqUInt64(record, rewardPow & "pow_share"),
      shareDen: ? reqUInt64(record, rewardPow & "share_den"),
      slotWindow: ? reqUInt64(record, rewardPow & "slot_window")),
    executionMarket: ExecutionMarketParameters(
      maxGasPerBlock: ? reqUInt64(record, execution & "max_gas_per_block"),
      feeAdjustmentRate: ? reqRatio(record, execution & "fee_adjustment_rate"),
      emaSmoothingFactor: ? reqRatio(record, execution & "ema_smoothing_factor")),
    storageMarket: StorageMarketParameters(
      maxAdjustmentFactor: ? reqRatio(record, storage & "max_adjustment_factor"),
      emaSmoothingFactor: ? reqRatio(record, storage & "ema_smoothing_factor")),
    blockRewards: BlockRewardsParameters(
      stakeTarget: ? reqUInt64(record, rewards & "stake_target"),
      emissionFactorScale: ? reqUInt64(record, rewards & "emission_factor_scale"),
      feeAverageNumerator: ? reqUInt64(record, rewards & "fee_average_numerator"),
      maxEmissionPerBlock: ? reqRatio(record, rewards & "max_emission_per_block"),
      blendShare: ? reqRatio(record, rewards & "blend_share")),
    gasProfile: GasProfile(
      transfer: ? reqUInt64(record, gas & "transfer"),
      channelConfig: ? reqUInt64(record, gas & "channel_config"),
      channelInscribe: ? reqUInt64(record, gas & "channel_inscribe"),
      channelDeposit: ? reqUInt64(record, gas & "channel_deposit"),
      channelWithdraw: ? reqUInt64(record, gas & "channel_withdraw"),
      channelTransfer: ? reqUInt64(record, gas & "channel_transfer"),
      sdpDeclare: ? reqUInt64(record, gas & "sdp_declare"),
      sdpWithdraw: ? reqUInt64(record, gas & "sdp_withdraw"),
      sdpActive: ? reqUInt64(record, gas & "sdp_active"),
      leaderClaim: ? reqUInt64(record, gas & "leader_claim"),
      claimPowReward: ? reqUInt64(record, gas & "claim_pow_reward")),
    time: TimeParameters(
      slotDurationInSeconds:
        ? reqUInt64(record, ["time", "slot_duration_in_seconds"])),
    mempool: MempoolParameters(
      transactionTtlInSeconds:
        ? reqUInt64(record, ["mempool", "transaction_ttl_in_seconds"]),
      retirementGraceInSeconds:
        ? reqUInt64(record, ["mempool", "retirement_grace_in_seconds"]))))

func parseEraSchedule*(root: YamlNode): Result[seq[EraEntry], string] =
  ## The entries of the `eras` mapping of `root`, sorted by first epoch.
  ## The file must list them in that order.
  let eras = yamlGetPathNode(root, ["eras"]).valueOr:
    return err("deployment-settings: missing eras")
  if eras.kind != yMapping:
    return err("deployment-settings: expected a mapping at eras")
  # The mapping is a hash table, so read the keys in the order of the file.
  var pairs = newSeqOfCap[(YamlNode, YamlNode)](eras.len)
  for key, value in eras.fields:
    pairs.add((key, value))
  pairs.sort(func(a, b: (YamlNode, YamlNode)): int =
    cmp((a[0].startPos.line, a[0].startPos.column),
        (b[0].startPos.line, b[0].startPos.column)))
  var entries = newSeqOfCap[EraEntry](eras.len)
  for (key, value) in pairs:
    if key.kind != yScalar:
      return err("deployment-settings: expected an epoch number key in eras")
    let path = @["eras", key.content]
    if $value.tag != "!V1":
      return err("deployment-settings: expected tag !V1 at " & path.join("."))
    let epoch = key.parseDecimal(uint64).valueOr:
      return err(
        "deployment-settings: expected an epoch number at " & path.join("."))
    if epoch > uint64(high(EpochNumber)):
      return err("deployment-settings: " & path.join(".") & " exceeds 32 bits")
    # The first epochs must increase in file order. A file that lists the
    # eras in another order is more probably a mistake than a choice.
    if entries.len > 0 and epoch <= uint64(entries[^1].firstEpoch):
      return err("deployment-settings: " & path.join(".") &
        " must come after epoch " & $entries[^1].firstEpoch)
    let record = reqRecord(value).valueOr:
      return err(error & " (in " & path.join(".") & ")")
    entries.add((EpochNumber(epoch), record))
  ok(entries)

{.pop.}
