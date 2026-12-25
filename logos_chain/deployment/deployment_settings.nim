# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://opensource.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Deployment settings: the era schedule, the protocol names and the genesis.
## **Genesis:** deployment YAML must define ``cryptarchia.genesis_block`` (Bedrock layout:
## ``header``, ``signature``, ``transactions``; the first transaction carries ``mantle_tx`` and
## ``ops_proofs``). Parsed into ``DeploymentSettings.genesisState`` (``GenesisState``:
## signed genesis mantle tx, ``faucet_pk``, ``genesis_block.header``, and ``genesis_block.signature``).

{.push raises: [].}

import
  std/[os, strutils],
  confutils/defs,
  stew/io2,
  stint,
  yaml/[data, dom],
  ../core/era/schedule,
  ./[deployment_settings_helpers, era_schedule]

from ../core/mantle/primitives import TokenValue
from ../core/types import blockId, createGenesisHeader
from ../ledger/sdp/blend_rewards import MaxCircuitQuota
from ../ledger/sdp/state import SnapshotFinalizationDelay
from ../zk/pol_lottery import Bn254POrder, isSupportedLotteryF

export dom, deployment_settings_helpers, schedule

type
  ProtocolNames* = object
    ## The protocol names and topics of the network.
    kademliaProtocolName*: string
    identifyProtocolName*: string
    chainSyncProtocolName*: string
    gossipsubProtocol*: string
    mempoolPubsubTopic*: string

  DeploymentSettings* = object
    eras*: EraSchedule
    protocolNames*: ProtocolNames
    genesisPool*: TokenValue ## POW_REWARD_POOL_GENESIS
    genesisState*: GenesisState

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

func validateStructure(root: YamlNode): Result[void, string] =
  template needPath(path: openArray[string]) =
    yamlGetPathNode(root, path).isOkOr:
      return err("deployment-settings: missing or invalid path: " & path.join("."))
  ? requireTopLevelMapping(root, "eras")
  ? requireTopLevelMapping(root, "network")
  ? requireTopLevelMapping(root, "cryptarchia")
  ? requireTopLevelMapping(root, "mempool")
  needPath(["network", "kademlia_protocol_name"])
  needPath(["network", "identify_protocol_name"])
  needPath(["network", "chain_sync_protocol_name"])
  needPath(["cryptarchia", "gossipsub_protocol"])
  needPath(["cryptarchia", "genesis_pool"])
  needPath(["cryptarchia", "faucet_pk"])
  ? validateCryptarchiaGenesisYaml(root)
  needPath(["mempool", "pubsub_topic"])
  ok()

const MaxIncludeDepth = 16

proc resolveIncludes(
    node: YamlNode, folder: string, depth = 0): Result[YamlNode, string] =
  ## `node` with each `!include` replaced by the root node of the named file.
  # A relative path starts at `folder`, the folder of the file that holds
  # the tag. The depth limit stops a file that includes itself.
  if $node.tag == "!include":
    if node.kind != yScalar:
      return err("deployment-settings: !include needs a path")
    if depth >= MaxIncludeDepth:
      return err("deployment-settings: !include nested deeper than " &
        $MaxIncludeDepth & " levels")
    let
      name = node.content
      path = if name.isAbsolute: name else: folder / name
      text = readAllChars(path).valueOr:
        return err("deployment-settings: cannot read " & name & ": " &
          ioErrorMsg(error))
      included = ? parseDeploymentSettingsYaml(text)
    return resolveIncludes(included, path.parentDir, depth + 1)
  case node.kind
  of yScalar:
    discard
  of ySequence:
    for child in node.elems.mitems:
      child = ? resolveIncludes(child, folder, depth)
  of yMapping:
    var resolved: seq[(YamlNode, YamlNode)]
    for key, value in node.pairs:
      resolved.add((key, ? resolveIncludes(value, folder, depth)))
    for (key, value) in resolved:
      node[key] = value
  ok(node)

func scheduleErrorText(e: ScheduleError): string =
  "deployment-settings: eras: entry " & $e.era & ": " &
    (if e.kind == ScheduleErrorKind.InvalidParameters: $e.parameter.get
     else: $e.kind)

proc parseDeploymentSettings*(
    text: string, folder: string): Result[DeploymentSettings, string] =
  ## Settings from YAML `text`. `folder` is where an `!include` path starts.
  let root = ? resolveIncludes(? parseDeploymentSettingsYaml(text), folder)
  if root.kind != yMapping:
    return err("deployment-settings: expected top-level mapping")
  ? validateStructure(root)
  let
    entries = ? parseEraSchedule(root)
    genesisState = ? parseDeploymentGenesisState(root)
  # A stale `body_root` in the file must fail at load.
  if genesisState.header != createGenesisHeader(genesisState.validGenesisTx):
    return err(
      "deployment-settings: genesis_block.header does not match the header " &
      "derived from the genesis mantle_tx")
  let
    param = cryptarchiaParameter(genesisState.validGenesisTx).valueOr:
      return err("deployment-settings: " & $error)
    eras = EraSchedule.init(
        entries, blockId(genesisState.header), uint64(param.genesisTime)).valueOr:
      return err(scheduleErrorText(error))
  ok(DeploymentSettings(
    eras: eras,
    protocolNames: ProtocolNames(
      kademliaProtocolName: ? reqScalar(root, ["network", "kademlia_protocol_name"]),
      identifyProtocolName: ? reqScalar(root, ["network", "identify_protocol_name"]),
      chainSyncProtocolName:
        ? reqScalar(root, ["network", "chain_sync_protocol_name"]),
      gossipsubProtocol: ? reqScalar(root, ["cryptarchia", "gossipsub_protocol"]),
      mempoolPubsubTopic: ? reqScalar(root, ["mempool", "pubsub_topic"])),
    genesisPool: ? reqUInt64(root, ["cryptarchia", "genesis_pool"]),
    genesisState: genesisState))

func validateEra(eras: EraSchedule, n: int): Result[void, string] =
  ## The checks of one era that `validate` of the record does not make.
  # lips PR #599 (not merged) makes the first three checks rules of the era
  # record: https://github.com/logos-co/logos-lips/pull/599
  template c: CryptarchiaParameters = eras.parameters(n).cryptarchia
  template blend: BlendParameters = eras.parameters(n).blend
  template need(cond: bool, msg: string) =
    if not cond:
      return err("deployment-settings: eras: entry " & $n & ": " & msg)
  # Proof of Work, Parameters: "F < P". P - F is a divisor of the floor.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/proof-of-work.md#parameters
  # The spec states this only in a code comment.
  need(c.emaSmoothingFactor < c.emaSmoothingPrecision,
    "ema_smoothing_factor must be below ema_smoothing_precision")
  # Proof of Work, Parameters: REWARD_TARGET_CAP is above REWARD_TARGET_FLOOR
  # and at most p - 1.
  let cap = c.rewardTargetCap
  need(cap > c.rewardTargetFloor.u256 and cap <= Bn254POrder - 1.u256,
    "minimum_difficulty must give a cap above the floor and at most p - 1")
  # Blend, Core Quota: "C · β_max > 0". The rounds of an epoch are its
  # slots, and `validate` makes them at least 1.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/blend-protocol.md#core-quota
  need(blend.numBlendLayers > 0 and blend.messageFrequencyPerRound.num > 0,
    "num_blend_layers and message_frequency_per_round must be above 0")
  # This release has lottery constants only for some `f`.
  need(isSupportedLotteryF(c.slotActivationCoeff),
    "slot_activation_coeff has no lottery constants in this release")
  # Proof of Quota: "a quota may be at most 2^20 - 1". No rule of the era
  # record states this bound, so this release checks it at load.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/proof-of-quota.md#constraints
  need(
    blend.numBlendLayers.u128 * (blend.dataReplicationFactor.u128 + 1.u128) <
      MaxCircuitQuota.u128,
    "the leader quota num_blend_layers * (1 + data_replication_factor) " &
      "must be below 2^20 in this release")
  # "EPOCH_POW_DISTRIBUTION_RATE_NUM must be at most
  # EPOCH_POW_DISTRIBUTION_RATE_DEN", from lips PR #551 (not merged). The
  # reward is then at most the pool.
  # https://github.com/logos-co/logos-lips/pull/551
  need(c.rateNum <= c.rateDen, "rate_num must be at most rate_den")
  # lips PR #551 computes the reward in unsigned 128-bit integers. The three
  # factors of the divisor are `uint64`, so their product can need 192 bits,
  # and the spec does not say what occurs then. This release refuses the era
  # at load.
  need(
    c.rateDen.u256 * c.targetClaimsPerBlock.u256 *
      eras.expectedBlocksPerEpoch(n).u256 <= stuint(high(UInt128), 256),
    "rate_den * target_claims_per_block * expected blocks per epoch " &
      "must fit 128 bits")
  # An `inactivity_period` below the snapshot delay excludes every
  # declaration. The spec permits such a value, and no spec rule requires
  # this check. This release refuses it at load.
  need(c.serviceParams[ServiceType.bn] >= SnapshotFinalizationDelay,
    "the inactivity_period of BN must be at least 2")
  ok()

func validateDeploymentSettings*(ds: DeploymentSettings): Result[void, string] =
  template need(cond: bool, msg: string) =
    if not cond:
      return err(msg)
  # The ledger reads only era 0 until the rules across eras exist. A release
  # that does not implement the rules of an era halts. The spec halts only
  # for the eras from the latest immutable block to the era in force. This
  # release refuses every schedule of more than one era.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/bedrock-eras.md#era-of-chain-data
  need(ds.eras.len == 1,
    "deployment-settings: eras: this release supports only one era")
  for n in 0 ..< ds.eras.len:
    ? ds.eras.validateEra(n)
  template names: ProtocolNames = ds.protocolNames
  for (name, value) in [
      ("network.kademlia_protocol_name", names.kademliaProtocolName),
      ("network.identify_protocol_name", names.identifyProtocolName),
      ("network.chain_sync_protocol_name", names.chainSyncProtocolName),
      ("cryptarchia.gossipsub_protocol", names.gossipsubProtocol),
      ("mempool.pubsub_topic", names.mempoolPubsubTopic)]:
    need(value.startsWith("/"), name & " must start with '/'")
  ok()

proc loadDeploymentSettings*(
    deploymentSettingsFile: InputFile): Result[DeploymentSettings, string] =
  let
    path = string(deploymentSettingsFile)
    text = readAllChars(path).valueOr:
      return err("deployment-settings: cannot read " & path & ": " & ioErrorMsg(error))
    folder = if path.parentDir.len == 0: "." else: path.parentDir
    ds = ? parseDeploymentSettings(text, folder)
  ? validateDeploymentSettings(ds)
  ok(ds)

{.pop.}
