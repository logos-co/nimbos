# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  std/[os, strutils],
  unittest2,
  stew/io2,
  ../logos_chain/conf,
  ../logos_chain/core/types,
  ../logos_chain/deployment/deployment_settings

const
  testsDir = currentSourcePath.rsplit({os.DirSep, os.AltSep}, 1)[0]
  deploymentSettingsPath = testsDir / "../config/deployment-settings.yaml"
  incompleteFixturePath = testsDir / "fixtures/deployment-settings-incomplete.yaml"
  malformedFixturePath = testsDir / "fixtures/deployment-settings-malformed.yaml"
  emptyScalarsFixturePath = testsDir / "fixtures/deployment-settings-empty-scalars.yaml"
  noLeadingSlashFixturePath = testsDir / "fixtures/deployment-settings-no-leading-slash.yaml"
  wrongTypesFixturePath = testsDir / "fixtures/deployment-settings-wrong-types.yaml"
  deploymentSettingsBlendBlock = """
blend:
  common:
    num_blend_layers: 1
    minimum_network_size: 1
    protocol_name: /stub/blend
    data_replication_factor: 0
  core:
    scheduler:
      cover:
        message_frequency_per_round: 1.0
      delayer:
        maximum_release_delay_in_rounds: 1
    minimum_messages_coefficient: 1
    normalization_constant: 1.0
    activity_threshold_sensitivity: 1
"""

const deploymentGenesisBlockMin = """
  genesis_block:
    header:
      version: Bedrock
      parent_block: '0000000000000000000000000000000000000000000000000000000000000000'
      slot: 0
      body_root: d1cdbc88f45b7171c62d680738488eadc90e1fd6c7c35d2218f0a733dd137028
      proof_of_leadership:
        proof: '0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
        entropy_contribution: '0000000000000000000000000000000000000000000000000000000000000000'
        leader_key: '0000000000000000000000000000000000000000000000000000000000000000'
        voucher_cm: '0000000000000000000000000000000000000000000000000000000000000000'
    signature: '00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
    transactions:
    - mantle_tx:
        ops:
        - opcode: 0
          payload:
            inputs: []
            outputs:
            - value: 1
              pk: '0000000000000000000000000000000000000000000000000000000000000001'
        - opcode: 17
          payload:
            channel_id: '0000000000000000000000000000000000000000000000000000000000000000'
            inscription: '00'
            parent: '0000000000000000000000000000000000000000000000000000000000000000'
            signer: '0000000000000000000000000000000000000000000000000000000000000000'
      ops_proofs:
      - !ZkSig
        pi_a: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
        pi_b: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
        pi_c: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
      - !Ed25519Sig '00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
"""

const deploymentSettingsCryptarchiaBlock = """
cryptarchia:
  epoch_config:
    epoch_stake_distribution_stabilization: 1
    epoch_period_nonce_buffer: 1
    epoch_period_nonce_stabilization: 1
  security_param: 1
  uncle_reference_window_in_block: 12
  slot_activation_coeff:
    numerator: 1
    denominator: 20
  learning_rate: 0.5
  sdp_config:
    service_params:
      BN:
        inactivity_period: 2
        epoch: 0
    min_stake:
      threshold: 1
      timestamp: 0
  pow_config:
    reward:
      genesis_pool: 50000000
      minimum_difficulty: 19
      ema_smoothing_factor: 9
      ema_smoothing_precision: 10
      target_claims_per_block: 1
      rate_num: 1
      rate_den: 10
      pow_share: 10
      share_den: 100
      slot_window: 200
  gossipsub_protocol: /a/cryp
""" & deploymentGenesisBlockMin & """
  faucet_pk: '0000000000000000000000000000000000000000000000000000000000000001'
"""

const deploymentSettingsTimeBlock = """
time:
  slot_duration: '1.0'
"""

## Full structural stub + one protocol leaf as a sequence instead of a scalar (indices 0..4: kademlia, identify, chain_sync, mempool, cryptarchia).
const nonScalarLeafYaml: array[5, string] = [
  deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name:
    - /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock & "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
""",
  deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name:
    - /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock & "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
""",
  deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name:
    - /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock & "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
""",
  deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock & "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic:
    - /a/mem
""",
  deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & """
cryptarchia:
  epoch_config:
    epoch_stake_distribution_stabilization: 1
    epoch_period_nonce_buffer: 1
    epoch_period_nonce_stabilization: 1
  security_param: 1
  uncle_reference_window_in_block: 12
  slot_activation_coeff:
    numerator: 1
    denominator: 20
  learning_rate: 0.5
  sdp_config:
    service_params:
      BN:
        inactivity_period: 2
        epoch: 0
    min_stake:
      threshold: 1
      timestamp: 0
  pow_config:
    reward:
      genesis_pool: 50000000
      minimum_difficulty: 19
      ema_smoothing_factor: 9
      ema_smoothing_precision: 10
      target_claims_per_block: 1
      rate_num: 1
      rate_den: 10
      pow_share: 10
      share_den: 100
      slot_window: 200
  gossipsub_protocol:
    - /a/cryp
""" & deploymentGenesisBlockMin & """
  faucet_pk: '0000000000000000000000000000000000000000000000000000000000000001'
""" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
""",
]

## Minimal valid YAML for parse + validate (matches cfgsync deployment-settings shape).
const minimalValidYaml = deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock & "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
"""

suite "deployment-settings":
  test "parse and validate canonical deployment-settings YAML":
    check fileExists(deploymentSettingsPath)
    let
      text = readAllChars(deploymentSettingsPath).valueOr:
        check false
        return
      ds = parseDeploymentSettings(text).valueOr:
        check false
        return
    check:
      validateDeploymentSettings(ds).isOk
      ds.network.kademliaProtocolName.len > 0
      ds.mempool.pubsubTopic.startsWith("/")
      ds.blend.common.numBlendLayers > 0
      ds.cryptarchia.genesisState.validGenesisTx.tx.ops.len > 0

  test "deployment-settings: mantle_tx ops and ops_proofs are block sequences":
    let
      text = readAllChars(deploymentSettingsPath).valueOr:
        check false
        return
      root = parseDeploymentSettingsYaml(text).valueOr:
        check false
        return
      crypt = yamlGetPathNode(root, ["cryptarchia"]).get()
      gb = yamlGetPathNode(crypt, ["genesis_block"]).get()
      txs = yamlGetPathNode(gb, ["transactions"]).get()
      tx0 = txs[0]
      mt = yamlGetPathNode(tx0, ["mantle_tx"]).get()
      ops = yamlGetPathNode(mt, ["ops"]).get()
    check:
      ops.kind == ySequence
      ops.elems.len == 3
    let proofs = yamlGetPathNode(tx0, ["ops_proofs"]).get()
    check:
      proofs.kind == ySequence
      proofs.elems.len == 3

  test "loadDeploymentSettings validates canonical YAML":
    var c = LBNodeConf(cmd: BNStartUpCmd.lbNode)
    c.deploymentSettingsFile = InputFile(deploymentSettingsPath)
    let r = loadDeploymentSettings(c.deploymentSettingsFile)
    check:
      r.isOk
      r.get.network.kademliaProtocolName.len > 0
      r.get.network.identifyProtocolName.len > 0

  test "loadDeploymentSettings fails for missing file with clear message":
    let missingPath = getTempDir() / "nimbos_deployment_nonexistent_7f2a9c1e.yaml"
    var c = LBNodeConf(cmd: BNStartUpCmd.lbNode)
    c.deploymentSettingsFile = InputFile(missingPath)
    let r = loadDeploymentSettings(c.deploymentSettingsFile)
    check:
      r.isErr
      "cannot read" in r.error
      missingPath in r.error

  test "loadDeploymentSettings fails for incomplete YAML":
    check fileExists(incompleteFixturePath)
    var c = LBNodeConf(cmd: BNStartUpCmd.lbNode)
    c.deploymentSettingsFile = InputFile(incompleteFixturePath)
    let r = loadDeploymentSettings(c.deploymentSettingsFile)
    check:
      r.isErr
      "deployment-settings" in r.error

  test "loadDeploymentSettings fails for malformed YAML file":
    check fileExists(malformedFixturePath)
    var c = LBNodeConf(cmd: BNStartUpCmd.lbNode)
    c.deploymentSettingsFile = InputFile(malformedFixturePath)
    let r = loadDeploymentSettings(c.deploymentSettingsFile)
    check:
      r.isErr
      "deployment-settings" in r.error

  test "parseDeploymentSettingsYaml: empty stream":
    let r = parseDeploymentSettingsYaml("")
    check:
      r.isErr
      "deployment-settings" in r.error

  test "parseDeploymentSettingsYaml: invalid YAML syntax":
    let r = parseDeploymentSettingsYaml("network: [\n  x")
    check:
      r.isErr
      "deployment-settings" in r.error

  test "parseDeploymentSettingsYaml: multiple documents rejected":
    let r = parseDeploymentSettingsYaml("---\nfoo: bar\n...\n---\nbaz: qux\n...")
    check:
      r.isErr
      "deployment-settings" in r.error

  test "parseDeploymentSettings: top-level must be mapping (scalar root)":
    let r = parseDeploymentSettings("plain_scalar")
    check:
      r.isErr
      "expected top-level mapping" in r.error

  test "parseDeploymentSettings: top-level must be mapping (sequence root)":
    let r = parseDeploymentSettings("- a\n- b")
    check:
      r.isErr
      "expected top-level mapping" in r.error

  test "parseDeploymentSettings: missing required paths":
    let r = parseDeploymentSettings("network:\n  kademlia_protocol_name: /x\n")
    check:
      r.isErr
      "missing top-level section: blend" in r.error

  test "parseDeploymentSettings: missing cryptarchia.uncle_reference_window_in_block":
    let r = parseDeploymentSettings(
      minimalValidYaml.replace("  uncle_reference_window_in_block: 12\n", ""))
    check:
      r.isErr
      "missing or invalid path: cryptarchia.uncle_reference_window_in_block" in
        r.error

  test "parseDeploymentSettings: network not a mapping":
    check fileExists(wrongTypesFixturePath)
    let
      text = readAllChars(wrongTypesFixturePath).valueOr:
        check false
        return
      r = parseDeploymentSettings(text)
    check:
      r.isErr
      "expected top-level section 'network' to be a mapping" in r.error

  test "parseDeploymentSettings: non-scalar leaf network.kademlia_protocol_name":
    let r = parseDeploymentSettings(nonScalarLeafYaml[0])
    check:
      r.isErr
      "missing or non-scalar" in r.error

  test "parseDeploymentSettings: non-scalar leaf network.identify_protocol_name":
    let r = parseDeploymentSettings(nonScalarLeafYaml[1])
    check:
      r.isErr
      "missing or non-scalar" in r.error

  test "parseDeploymentSettings: non-scalar leaf network.chain_sync_protocol_name":
    let r = parseDeploymentSettings(nonScalarLeafYaml[2])
    check:
      r.isErr
      "missing or non-scalar" in r.error

  test "parseDeploymentSettings: non-scalar leaf mempool.pubsub_topic":
    let r = parseDeploymentSettings(nonScalarLeafYaml[3])
    check:
      r.isErr
      "missing or non-scalar" in r.error

  test "parseDeploymentSettings: non-scalar leaf cryptarchia.gossipsub_protocol":
    let r = parseDeploymentSettings(nonScalarLeafYaml[4])
    check:
      r.isErr
      "missing or non-scalar" in r.error

  test "validateDeploymentSettings: empty kademlia string":
    check fileExists(emptyScalarsFixturePath)
    let
      text = readAllChars(emptyScalarsFixturePath).valueOr:
        check false
        return
      ds = parseDeploymentSettings(text).valueOr:
        check false
        return
      v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "empty network.kademlia_protocol_name" in v.error

  test "validateDeploymentSettings: protocol without leading slash":
    check fileExists(noLeadingSlashFixturePath)
    let
      text = readAllChars(noLeadingSlashFixturePath).valueOr:
        check false
        return
      ds = parseDeploymentSettings(text).valueOr:
        check false
        return
      v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "kademlia_protocol_name must start with '/'" in v.error

  test "validateDeploymentSettings: all checks pass for minimal valid":
    let ds = parseDeploymentSettings(minimalValidYaml).valueOr:
      check false
      return
    check validateDeploymentSettings(ds).isOk

  test "deploymentSettingsFromYaml: typed fields and genesis subtree on minimal valid":
    let ds = parseDeploymentSettings(minimalValidYaml).valueOr:
      check false
      return
    check:
      ds.blend.common.protocolName == "/stub/blend"
      ds.time.slotDuration == 1.seconds
      ds.cryptarchia.securityParam == 1
      ds.cryptarchia.uncleReferenceWindowInBlock == 12'u32
      ds.cryptarchia.genesisState.validGenesisTx.tx.ops.len == 2

  test "validateDeploymentSettings: empty blend.common.protocol_name":
    let badYaml = deploymentSettingsBlendBlock.replace(
        "protocol_name: /stub/blend", "protocol_name: \"\"") & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock & "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
"""
    let
      ds = parseDeploymentSettings(badYaml).valueOr:
        check false
        return
      v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "empty blend.common.protocol_name" in v.error

  test "parseDeploymentSettings: genesis header still uses block_root":
    let badYaml = deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock.replace("body_root:", "block_root:") &
      "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
"""
    let r = parseDeploymentSettings(badYaml)
    check:
      r.isErr
      "block_root was renamed to body_root" in r.error

  test "parseDeploymentSettings: genesis block with a non-empty uncle list":
    let badYaml = deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock.replace(
        "    transactions:", "    uncle_headers: [x]\n    transactions:") &
      "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
"""
    let r = parseDeploymentSettings(badYaml)
    check:
      r.isErr
      "uncle_headers must be an empty sequence" in r.error

  test "validateDeploymentSettings: zero cryptarchia slot coeff denominator":
    let badYaml = deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock.replace("denominator: 20", "denominator: 0") &
      "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
"""
    let
      ds = parseDeploymentSettings(badYaml).valueOr:
        check false
        return
      v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "cryptarchia.slot_activation_coeff.denominator must be > 0" in v.error

  test "validateDeploymentSettings: slot coeff without pinned lottery constants":
    let badYaml = deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock.replace("denominator: 20", "denominator: 7") &
      "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
"""
    let
      ds = parseDeploymentSettings(badYaml).valueOr:
        check false
        return
      v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "pinned lottery constants" in v.error

  test "parseDeploymentSettings: epoch wider than 32 bits":
    let badYaml = deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock.replace(
      "        epoch: 0", "        epoch: 4294967296") &
      "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
"""
    let r = parseDeploymentSettings(badYaml)
    check:
      r.isErr
      "exceeds 32 bits" in r.error

  test "parseDeploymentSettings: negative epoch":
    let badYaml = deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock.replace(
      "        epoch: 0", "        epoch: -1") &
      "\n" & deploymentSettingsTimeBlock & """
mempool:
  pubsub_topic: /a/mem
"""
    let r = parseDeploymentSettings(badYaml)
    check:
      r.isErr
      "non-negative integer" in r.error

  test "parseDeploymentSettings: min_stake reads a u64 threshold and ignores timestamp":
    # Fails if the loader needs min_stake.epoch or reads threshold as int.
    func withMinStake(minStake: string): string =
      minimalValidYaml.replace(
        "      threshold: 1\n      timestamp: 0\n", minStake)
    let
      ds = parseDeploymentSettings(withMinStake(
        "      threshold: 18446744073709551615\n      timestamp: 7\n")).valueOr:
        check false
        return
      noTimestamp = parseDeploymentSettings(
        withMinStake("      threshold: 1\n"))
    check:
      ds.cryptarchia.sdpConfig.minStake.threshold == high(uint64)
      noTimestamp.isOk

  test "validateDeploymentSettings: zero learning rate denominator":
    var ds = parseDeploymentSettings(minimalValidYaml).valueOr:
      check false
      return
    # The decimal parser never yields den == 0; guards direct construction.
    ds.cryptarchia.learningRate.den = 0
    let v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "cryptarchia.learning_rate denominator must be > 0" in v.error

  test "validateDeploymentSettings: sub-second time.slot_duration":
    let badYaml = deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock &
      "\n" & deploymentSettingsTimeBlock.replace("'1.0'", "'0.5'") & """
mempool:
  pubsub_topic: /a/mem
"""
    let
      ds = parseDeploymentSettings(badYaml).valueOr:
        check false
        return
      v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "time.slot_duration must be at least 1s" in v.error

  test "parseDeploymentSettings: empty time.slot_duration":
    const badYaml = deploymentSettingsBlendBlock & """
network:
  kademlia_protocol_name: /a/kad
  identify_protocol_name: /a/id
  chain_sync_protocol_name: /a/sync
""" & "\n" & deploymentSettingsCryptarchiaBlock & """
time:
  slot_duration: ''
mempool:
  pubsub_topic: /a/mem
"""
    let p = parseDeploymentSettings(badYaml)
    check:
      p.isErr
      "time.slot_duration" in p.error

  test "yamlGetMap: missing key returns none":
    let root = parseDeploymentSettingsYaml(minimalValidYaml).valueOr:
      check false
      return
    check yamlGetPathNode(root, ["nonexistent_key"]).isNone

  test "yamlGetMap: non-mapping node returns none":
    let root = parseDeploymentSettingsYaml("hello").valueOr:
      check false
      return
    check yamlGetPathNode(root, ["x"]).isNone

  test "validateDeploymentSettings: mismatched genesis header body_root":
    var ds = parseDeploymentSettings(minimalValidYaml).valueOr:
      check false
      return
    ds.cryptarchia.genesisState.header.bodyRoot = default(Hash32)
    let v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "genesis_block.header does not match header derived from genesis mantle_tx" in v.error

  test "validateDeploymentSettings: mismatched genesis header slot":
    var ds = parseDeploymentSettings(minimalValidYaml).valueOr:
      check false
      return
    ds.cryptarchia.genesisState.header.slot = 1
    let v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "genesis_block.header does not match header derived from genesis mantle_tx" in v.error

  test "parseDeploymentSettings: invalid genesis transaction rejected eagerly":
    # Empty ops in genesis mantle tx
    let
      badYaml = minimalValidYaml.replace("opcode: 0", "opcode: 99")
      p = parseDeploymentSettings(badYaml)
    check:
      p.isErr
      "unsupported opcode" in p.error

  test "validateDeploymentSettings: security_param * slot_activation_coeff denominator overflow":
    var ds = parseDeploymentSettings(minimalValidYaml).get()
    ds.cryptarchia.securityParam = 2
    ds.cryptarchia.slotActivationCoeff.den = uint64.high
    let v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "overflows uint64" in v.error

  test "validateDeploymentSettings: epoch length overflow":
    var ds = parseDeploymentSettings(minimalValidYaml).get()
    # The largest security_param whose base period fits uint64. The epoch is
    # three base periods long, so its length does not fit.
    ds.cryptarchia.securityParam =
      int(uint64.high div ds.cryptarchia.slotActivationCoeff.den)
    let v = validateDeploymentSettings(ds)
    check:
      v.isErr
      "epoch length in slots overflows uint64" in v.error

  test "parseDeploymentSettings reads pow_config.reward":
    let ds = parseDeploymentSettings(minimalValidYaml).get()
    template reward: untyped = ds.cryptarchia.powReward
    check:
      reward.genesisPool == 50_000_000'u64
      reward.slotWindow == 200'u64
    let
      powStart = minimalValidYaml.find("  pow_config:")
      powEnd = minimalValidYaml.find("  gossipsub_protocol:")
      noPow = parseDeploymentSettings(
        minimalValidYaml[0 ..< powStart] & minimalValidYaml[powEnd .. ^1])
    check "missing or invalid path: cryptarchia.pow_config.reward.genesis_pool" in
      noPow.error

  test "validateDeploymentSettings rejects PoW values that break the reward arithmetic":
    var spec = parseDeploymentSettings(minimalValidYaml).valueOr:
      check false
      return
    # The values of Proof of Work 1.1.0, Parameters.
    spec.cryptarchia.powReward = PowRewardSettings(
      genesisPool: 50_000_000, minimumDifficulty: 26, emaSmoothingFactor: 9,
      emaSmoothingPrecision: 10, targetClaimsPerBlock: 10, rateNum: 1,
      rateDen: 200, powShare: 10, shareDen: 100, slotWindow: 300)
    check validateDeploymentSettings(spec).isOk
    template rejects(field, value: untyped, message: string) =
      var ds = spec
      ds.cryptarchia.powReward.field = value
      check message in validateDeploymentSettings(ds).error
    rejects(emaSmoothingFactor, 10, "ema_smoothing_factor must be < ema_smoothing_precision")
    rejects(powShare, 101, "pow_share must be <= share_den")
    rejects(rateNum, 201, "rate_num must be <= rate_den")
    # A shift of 0 gives the cap p, above p - 1.
    rejects(minimumDifficulty, 0, "cap above the floor and at most p - 1")
    # p shr 251 is 6, at or below the floor of 9.
    rejects(minimumDifficulty, 251, "cap above the floor and at most p - 1")
    rejects(shareDen, 0, "share_den is a divisor")
    rejects(rateDen, 0, "rate_den is a divisor")
    rejects(targetClaimsPerBlock, 0, "target_claims_per_block is a divisor")
    # The full fee as the share and the full pool as the rate are valid.
    var full = spec
    full.cryptarchia.powReward.powShare = 100
    full.cryptarchia.powReward.rateNum = 200
    check validateDeploymentSettings(full).isOk
    # N_b is 3 in this config. With one factor of 2^64 - 1 the reward divisor
    # fits 128 bits. With two it is 3 * (2^64 - 1)^2, above 2^128.
    spec.cryptarchia.powReward.targetClaimsPerBlock = high(uint64)
    check validateDeploymentSettings(spec).isOk
    rejects(rateDen, high(uint64), "must fit 128 bits")

  test "rewardTargetFloor is 1 without smoothing":
    # max(1, ceil(0 / 10)) = 1.
    let noSmoothing = PowRewardSettings(
      emaSmoothingFactor: 0, emaSmoothingPrecision: 10)
    check noSmoothing.rewardTargetFloor == 1'u64

{.pop.}
