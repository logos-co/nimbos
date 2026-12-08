# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://opensource.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## **Genesis:** deployment YAML must define ``cryptarchia.genesis_block`` (Bedrock layout:
## ``header``, ``signature``, ``transactions``; the first transaction carries ``mantle_tx`` and
## ``ops_proofs``). Parsed into ``CryptarchiaDeploymentSettings.genesisState`` (``GenesisState``:
## signed genesis mantle tx, ``faucet_pk``, ``genesis_block.header``, and ``genesis_block.signature``).

{.push raises: [].}

import
  std/strutils,
  confutils/defs,
  stew/io2,
  stint,
  yaml/dom,
  ./deployment_settings_helpers

from ../consensus/clock import
  EpochSchedule, blocksForSlots, epochLength, slotsForBlocks
from ../core/mantle/primitives import EpochNumber, NumberOfEpochs, TokenValue
from ../core/types import createGenesisHeader
from ../zk/pol_lottery import Bn254POrder, isSupportedLotteryF

export
  dom,
  deployment_settings_helpers,
  EpochNumber,
  NumberOfEpochs

type
  BlendSchedulerCover = object
    messageFrequencyPerRound*: float

  BlendSchedulerDelayer = object
    maximumReleaseDelayInRounds: int

  BlendScheduler = object
    cover*: BlendSchedulerCover
    delayer*: BlendSchedulerDelayer

  BlendCore = object
    scheduler*: BlendScheduler
    minimumMessagesCoefficient: int
    normalizationConstant: float
    activityThresholdSensitivity*: int

  BlendCommon = object
    numBlendLayers*: int
    minimumNetworkSize*: int
    protocolName*: string
    dataReplicationFactor*: int

  BlendSettings = object
    common*: BlendCommon
    core*: BlendCore

  NetworkDeploymentSettings = object
    kademliaProtocolName*: string
    identifyProtocolName*: string
    chainSyncProtocolName*: string

  EpochConfig = object
    epochStakeDistributionStabilization*: int
    epochPeriodNonceBuffer*: int
    epochPeriodNonceStabilization*: int

  BnServiceParams* = object
    inactivityPeriod*: NumberOfEpochs
    epoch*: EpochNumber

  MinStake* = object
    threshold*: TokenValue

  SdpConfig* = object
    bn*: BnServiceParams
    minStake*: MinStake

  PowRewardSettings* = object
    genesisPool*: uint64 ## POW_REWARD_POOL_GENESIS
    minimumDifficulty*: uint32 ## n in REWARD_TARGET_CAP = p // 2**n
    emaSmoothingFactor*: uint64 ## F
    emaSmoothingPrecision*: uint64 ## P
    targetClaimsPerBlock*: uint64
    rateNum*: uint64
    rateDen*: uint64
    powShare*: uint64
    shareDen*: uint64
    slotWindow*: uint64 ## WINDOW, in slots

  CryptarchiaDeploymentSettings = object
    epochConfig*: EpochConfig
    securityParam*: int
    uncleReferenceWindowInBlock*: uint32 ## W, in expected block intervals
    slotActivationCoeff*: NonNegativeRatio ## f — exact rational, no float
    learningRate*: NonNegativeRatio ## beta — parsed exactly from the decimal scalar
    sdpConfig*: SdpConfig
    powReward*: PowRewardSettings
    gossipsubProtocol*: string
    genesisState*: GenesisState

  TimeDeploymentSettings* = object
    slotDuration*: Duration

  MempoolDeploymentSettings = object
    pubsubTopic*: string

  DeploymentSettings* = object
    blend*: BlendSettings
    network*: NetworkDeploymentSettings
    cryptarchia*: CryptarchiaDeploymentSettings
    time*: TimeDeploymentSettings
    mempool*: MempoolDeploymentSettings

func validateDeploymentSettingsStructure(root: YamlNode): Result[void, string] =
  template needPath(path: openArray[string]) =
    yamlGetPathNode(root, path).isOkOr:
      return err("deployment-settings: missing or invalid path: " & path.join("."))
  ? requireTopLevelMapping(root, "blend")
  ? requireTopLevelMapping(root, "network")
  ? requireTopLevelMapping(root, "cryptarchia")
  ? requireTopLevelMapping(root, "time")
  ? requireTopLevelMapping(root, "mempool")
  needPath(["blend", "common", "num_blend_layers"])
  needPath(["blend", "common", "minimum_network_size"])
  needPath(["blend", "common", "protocol_name"])
  needPath(["blend", "common", "data_replication_factor"])
  needPath(["blend", "core", "scheduler"])
  needPath(["blend", "core", "minimum_messages_coefficient"])
  needPath(["blend", "core", "normalization_constant"])
  needPath(["blend", "core", "activity_threshold_sensitivity"])
  needPath(["blend", "core", "scheduler", "cover", "message_frequency_per_round"])
  needPath(["blend", "core", "scheduler", "delayer", "maximum_release_delay_in_rounds"])
  needPath(["network", "kademlia_protocol_name"])
  needPath(["network", "identify_protocol_name"])
  needPath(["network", "chain_sync_protocol_name"])
  needPath(["cryptarchia", "epoch_config", "epoch_stake_distribution_stabilization"])
  needPath(["cryptarchia", "epoch_config", "epoch_period_nonce_buffer"])
  needPath(["cryptarchia", "epoch_config", "epoch_period_nonce_stabilization"])
  needPath(["cryptarchia", "security_param"])
  needPath(["cryptarchia", "uncle_reference_window_in_block"])
  needPath(["cryptarchia", "slot_activation_coeff", "numerator"])
  needPath(["cryptarchia", "slot_activation_coeff", "denominator"])
  needPath(["cryptarchia", "learning_rate"])
  needPath(["cryptarchia", "sdp_config", "service_params", "BN", "inactivity_period"])
  needPath(["cryptarchia", "sdp_config", "service_params", "BN", "epoch"])
  needPath(["cryptarchia", "sdp_config", "min_stake", "threshold"])
  needPath(["cryptarchia", "pow_config", "reward", "genesis_pool"])
  needPath(["cryptarchia", "pow_config", "reward", "minimum_difficulty"])
  needPath(["cryptarchia", "pow_config", "reward", "ema_smoothing_factor"])
  needPath(["cryptarchia", "pow_config", "reward", "ema_smoothing_precision"])
  needPath(["cryptarchia", "pow_config", "reward", "target_claims_per_block"])
  needPath(["cryptarchia", "pow_config", "reward", "rate_num"])
  needPath(["cryptarchia", "pow_config", "reward", "rate_den"])
  needPath(["cryptarchia", "pow_config", "reward", "pow_share"])
  needPath(["cryptarchia", "pow_config", "reward", "share_den"])
  needPath(["cryptarchia", "pow_config", "reward", "slot_window"])
  needPath(["cryptarchia", "gossipsub_protocol"])
  needPath(["cryptarchia", "faucet_pk"])
  ? validateCryptarchiaGenesisYaml(root)
  needPath(["time", "slot_duration"])
  needPath(["mempool", "pubsub_topic"])
  ok()

func powRewardSettingsFromYaml(root: YamlNode): Result[PowRewardSettings, string] =
  template path(key: string): untyped =
    ["cryptarchia", "pow_config", "reward", key]
  ok(PowRewardSettings(
    genesisPool: ? reqUInt64(root, path("genesis_pool")),
    minimumDifficulty: ? reqUInt32(root, path("minimum_difficulty")),
    emaSmoothingFactor: ? reqUInt64(root, path("ema_smoothing_factor")),
    emaSmoothingPrecision: ? reqUInt64(root, path("ema_smoothing_precision")),
    targetClaimsPerBlock: ? reqUInt64(root, path("target_claims_per_block")),
    rateNum: ? reqUInt64(root, path("rate_num")),
    rateDen: ? reqUInt64(root, path("rate_den")),
    powShare: ? reqUInt64(root, path("pow_share")),
    shareDen: ? reqUInt64(root, path("share_den")),
    slotWindow: ? reqUInt64(root, path("slot_window"))))

func deploymentSettingsFromYaml(root: YamlNode): Result[DeploymentSettings, string] =
  let parsedGenesis = ? parseDeploymentGenesisState(root)
  ok(DeploymentSettings(
    blend: BlendSettings(
      common: BlendCommon(
        numBlendLayers: ? reqInt(root, ["blend", "common", "num_blend_layers"]),
        minimumNetworkSize: ? reqInt(root, ["blend", "common", "minimum_network_size"]),
        protocolName: ? reqScalar(root, ["blend", "common", "protocol_name"]),
        dataReplicationFactor: ? reqInt(root, ["blend", "common", "data_replication_factor"])
      ),
      core: BlendCore(
        scheduler: BlendScheduler(
          cover: BlendSchedulerCover(
            messageFrequencyPerRound: ? reqFloat(
              root, ["blend", "core", "scheduler", "cover", "message_frequency_per_round"])
          ),
          delayer: BlendSchedulerDelayer(
            maximumReleaseDelayInRounds: ? reqInt(
              root, ["blend", "core", "scheduler", "delayer", "maximum_release_delay_in_rounds"])
          )
        ),
        minimumMessagesCoefficient: ? reqInt(root, ["blend", "core", "minimum_messages_coefficient"]),
        normalizationConstant: ? reqFloat(root, ["blend", "core", "normalization_constant"]),
        activityThresholdSensitivity: ? reqInt(root, ["blend", "core", "activity_threshold_sensitivity"])
      )
    ),
    network: NetworkDeploymentSettings(
      kademliaProtocolName: ? reqScalar(root, ["network", "kademlia_protocol_name"]),
      identifyProtocolName: ? reqScalar(root, ["network", "identify_protocol_name"]),
      chainSyncProtocolName: ? reqScalar(root, ["network", "chain_sync_protocol_name"])
    ),
    cryptarchia: CryptarchiaDeploymentSettings(
      epochConfig: EpochConfig(
        epochStakeDistributionStabilization: ? reqInt(
          root, ["cryptarchia", "epoch_config", "epoch_stake_distribution_stabilization"]),
        epochPeriodNonceBuffer: ? reqInt(
          root, ["cryptarchia", "epoch_config", "epoch_period_nonce_buffer"]),
        epochPeriodNonceStabilization: ? reqInt(
          root, ["cryptarchia", "epoch_config", "epoch_period_nonce_stabilization"])
      ),
      securityParam: ? reqInt(root, ["cryptarchia", "security_param"]),
      uncleReferenceWindowInBlock: ? reqUInt32(
        root, ["cryptarchia", "uncle_reference_window_in_block"]),
      slotActivationCoeff: NonNegativeRatio(
        num: ? reqUInt64(root, ["cryptarchia", "slot_activation_coeff", "numerator"]),
        den: ? reqUInt64(root, ["cryptarchia", "slot_activation_coeff", "denominator"])
      ),
      learningRate: ? reqDecimalRatio(root, ["cryptarchia", "learning_rate"]),
      sdpConfig: SdpConfig(
        bn: BnServiceParams(
          inactivityPeriod: ? reqUInt32(
            root, ["cryptarchia", "sdp_config", "service_params", "BN", "inactivity_period"]),
          epoch: ? reqUInt32(root, ["cryptarchia", "sdp_config", "service_params", "BN", "epoch"]),
        ),
        minStake: MinStake(
          threshold: ? reqUInt64(root, ["cryptarchia", "sdp_config", "min_stake", "threshold"]),
        )
      ),
      powReward: ? powRewardSettingsFromYaml(root),
      gossipsubProtocol: ? reqScalar(root, ["cryptarchia", "gossipsub_protocol"]),
      genesisState: parsedGenesis
    ),
    time: TimeDeploymentSettings(
      slotDuration: ? reqSlotDuration(root, ["time", "slot_duration"]),
    ),
    mempool: MempoolDeploymentSettings(
      pubsubTopic: ? reqScalar(root, ["mempool", "pubsub_topic"])
    )
  ))

func epochSchedule*(c: CryptarchiaDeploymentSettings): EpochSchedule =
  ## The epoch phases over the base period. Requires positive
  ## `security_param` and `f`.
  EpochSchedule(
    basePeriodLength:
      slotsForBlocks(uint64(c.securityParam), c.slotActivationCoeff),
    stakeDistributionStabilization:
      uint64(c.epochConfig.epochStakeDistributionStabilization),
    nonceBuffer: uint64(c.epochConfig.epochPeriodNonceBuffer),
    nonceStabilization: uint64(c.epochConfig.epochPeriodNonceStabilization))

func expectedBlocksPerEpoch*(c: CryptarchiaDeploymentSettings): uint64 =
  ## `EXPECTED_BLOCKS_PER_EPOCH`: the epoch length in slots times `f`.
  blocksForSlots(c.epochSchedule.epochLength, c.slotActivationCoeff)

func rewardTargetCap*(settings: PowRewardSettings): UInt256 =
  ## `REWARD_TARGET_CAP`: the field modulus shifted right by `minimum_difficulty`.
  if settings.minimumDifficulty >= 256:
    0.u256
  else:
    Bn254POrder shr int(settings.minimumDifficulty)

func rewardTargetFloor*(settings: PowRewardSettings): uint64 =
  ## `REWARD_TARGET_FLOOR`: max(1, ceil(F / (P - F))). Requires `F < P`.
  # ceil(F / d) is (F + d - 1) div d. With d = P - F the dividend is P - 1,
  # so no sum can overflow.
  let
    f = settings.emaSmoothingFactor
    p = settings.emaSmoothingPrecision
  max(1'u64, (p - 1) div (p - f))

proc parseDeploymentSettings*(text: string): Result[DeploymentSettings, string] =
  let root = ? parseDeploymentSettingsYaml(text)
  if root.kind != yMapping:
    return err("deployment-settings: expected top-level mapping")
  ? validateDeploymentSettingsStructure(root)
  deploymentSettingsFromYaml(root)

func validateDeploymentSettings*(ds: DeploymentSettings): Result[void, string] =
  template need(cond: bool, msg: string) =
    if not cond:
      return err(msg)
  need(ds.blend.common.numBlendLayers > 0, "blend.common.num_blend_layers must be > 0")
  need(ds.blend.common.minimumNetworkSize > 0, "blend.common.minimum_network_size must be > 0")
  need(ds.blend.common.dataReplicationFactor >= 0, "blend.common.data_replication_factor must be >= 0")
  need(ds.blend.core.minimumMessagesCoefficient > 0, "blend.core.minimum_messages_coefficient must be > 0")
  need(ds.blend.core.normalizationConstant > 0.0, "blend.core.normalization_constant must be > 0")
  need(ds.blend.core.activityThresholdSensitivity > 0, "blend.core.activity_threshold_sensitivity must be > 0")
  need(ds.blend.core.scheduler.cover.messageFrequencyPerRound > 0.0,
    "blend.core.scheduler.cover.message_frequency_per_round must be > 0")
  need(ds.blend.core.scheduler.delayer.maximumReleaseDelayInRounds > 0,
    "blend.core.scheduler.delayer.maximum_release_delay_in_rounds must be > 0")

  need(ds.cryptarchia.epochConfig.epochStakeDistributionStabilization > 0,
    "cryptarchia.epoch_config.epoch_stake_distribution_stabilization must be > 0")
  need(ds.cryptarchia.epochConfig.epochPeriodNonceBuffer > 0,
    "cryptarchia.epoch_config.epoch_period_nonce_buffer must be > 0")
  need(ds.cryptarchia.epochConfig.epochPeriodNonceStabilization > 0,
    "cryptarchia.epoch_config.epoch_period_nonce_stabilization must be > 0")
  need(ds.cryptarchia.securityParam > 0, "cryptarchia.security_param must be > 0")
  need(ds.cryptarchia.slotActivationCoeff.num > 0,
    "cryptarchia.slot_activation_coeff.numerator must be > 0")
  need(ds.cryptarchia.slotActivationCoeff.den > 0,
    "cryptarchia.slot_activation_coeff.denominator must be > 0")
  need(
    uint64(ds.cryptarchia.securityParam) <= uint64.high div ds.cryptarchia.slotActivationCoeff.den,
    "cryptarchia: security_param * slot_activation_coeff denominator overflows uint64"
  )
  # The epoch length is computed in uint64, which wraps. A wrapped length
  # gives wrong epoch boundaries, and an expected block count of 0 makes the
  # PoW reward divide by 0.
  let ec = ds.cryptarchia.epochConfig
  need(
    (uint64(ec.epochStakeDistributionStabilization).u256 +
      uint64(ec.epochPeriodNonceBuffer).u256 +
      uint64(ec.epochPeriodNonceStabilization).u256) *
      ds.cryptarchia.epochSchedule.basePeriodLength.u256 <= high(uint64).u256,
    "cryptarchia: epoch length in slots overflows uint64")
  need(isSupportedLotteryF(ds.cryptarchia.slotActivationCoeff),
    "cryptarchia.slot_activation_coeff must have pinned lottery constants")
  need(ds.cryptarchia.learningRate.num > 0, "cryptarchia.learning_rate must be > 0")
  need(ds.cryptarchia.learningRate.den > 0,
    "cryptarchia.learning_rate denominator must be > 0")
  need(ds.cryptarchia.sdpConfig.bn.inactivityPeriod >= 2,
    "cryptarchia.sdp_config.service_params.BN.inactivity_period must be >= 2")
  template reward: untyped = ds.cryptarchia.powReward
  # Proof of Work, Parameters: "F < P". P - F is a divisor of the floor.
  # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/proof-of-work.md#parameters
  need(reward.emaSmoothingFactor < reward.emaSmoothingPrecision,
    "cryptarchia.pow_config.reward.ema_smoothing_factor must be < ema_smoothing_precision")
  need(reward.shareDen > 0,
    "cryptarchia.pow_config.reward.share_den is a divisor and must be > 0")
  need(reward.rateDen > 0,
    "cryptarchia.pow_config.reward.rate_den is a divisor and must be > 0")
  need(reward.targetClaimsPerBlock > 0,
    "cryptarchia.pow_config.reward.target_claims_per_block is a divisor and must be > 0")
  # Proof of Work 1.1.1, Parameters, a proposed revision (logos-lips#551):
  # "EPOCH_POW_DISTRIBUTION_RATE_NUM must be at most
  # EPOCH_POW_DISTRIBUTION_RATE_DEN". The reward is then at most the pool.
  # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/proof-of-work.md#parameters
  need(reward.rateNum <= reward.rateDen,
    "cryptarchia.pow_config.reward.rate_num must be <= rate_den")
  # Proof of Work 1.1.1, Reward Pool, a proposed revision (logos-lips#551):
  # the reward per claim is computed in unsigned 128-bit integers, and the
  # arithmetic is checked. The three factors of the divisor are uint64, so
  # their product can need 192 bits.
  need(
    reward.rateDen.u256 * reward.targetClaimsPerBlock.u256 *
      ds.cryptarchia.expectedBlocksPerEpoch.u256 <= stuint(high(UInt128), 256),
    "cryptarchia.pow_config.reward: rate_den * target_claims_per_block * " &
      "expected blocks per epoch must fit 128 bits")
  # The pool takes at most the full fee, so the net fee is not negative.
  need(reward.powShare <= reward.shareDen,
    "cryptarchia.pow_config.reward.pow_share must be <= share_den")
  # Proof of Work, Parameters: REWARD_TARGET_CAP is above REWARD_TARGET_FLOOR
  # and at most p - 1.
  let cap = reward.rewardTargetCap
  need(cap > reward.rewardTargetFloor.u256 and cap <= Bn254POrder - 1.u256,
    "cryptarchia.pow_config.reward.minimum_difficulty must give a cap " &
      "above the floor and at most p - 1")
  need(ds.network.kademliaProtocolName.len > 0, "empty network.kademlia_protocol_name")
  need(ds.network.identifyProtocolName.len > 0, "empty network.identify_protocol_name")
  need(ds.network.chainSyncProtocolName.len > 0, "empty network.chain_sync_protocol_name")
  # Sub-second durations would truncate to a zero slot length; the spec pins
  # slot length at 1 second:
  # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/cryptarchia-v1-protocol.md#constants
  need(ds.time.slotDuration >= 1.seconds, "time.slot_duration must be at least 1s")
  need(ds.mempool.pubsubTopic.len > 0, "empty mempool.pubsub_topic")
  need(ds.cryptarchia.gossipsubProtocol.len > 0, "empty cryptarchia.gossipsub_protocol")
  need(ds.blend.common.protocolName.len > 0, "empty blend.common.protocol_name")
  need(ds.blend.common.protocolName.startsWith("/"), "blend.common.protocol_name must start with '/'")
  need(ds.network.kademliaProtocolName.startsWith("/"), "network.kademlia_protocol_name must start with '/'")
  need(ds.network.identifyProtocolName.startsWith("/"), "network.identify_protocol_name must start with '/'")
  need(
    ds.network.chainSyncProtocolName.startsWith("/"),
    "network.chain_sync_protocol_name must start with '/'"
  )
  need(ds.mempool.pubsubTopic.startsWith("/"), "mempool.pubsub_topic must start with '/'")
  need(ds.cryptarchia.gossipsubProtocol.startsWith("/"), "cryptarchia.gossipsub_protocol must start with '/'")

  let expectedHeader = createGenesisHeader(
      ds.cryptarchia.genesisState.validGenesisTx)
  need(
    ds.cryptarchia.genesisState.header == expectedHeader,
    "cryptarchia: genesis_block.header does not match header derived from genesis mantle_tx"
  )

  ok()

proc loadDeploymentSettings*(deploymentSettingsFile: InputFile): Result[DeploymentSettings, string] =
  let
    path = string(deploymentSettingsFile)
    textRes = readAllChars(path)
  if textRes.isErr():
    return err("deployment-settings: cannot read " & path & ": " & ioErrorMsg(textRes.error))
  let
    text = textRes.get()
    ds = ? parseDeploymentSettings(text)
  ? validateDeploymentSettings(ds)
  ok(ds)

export
  parseDeploymentSettings,
  validateDeploymentSettings,
  loadDeploymentSettings

{.pop.}
