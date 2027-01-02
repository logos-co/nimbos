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
  stew/[byteutils, io2],
  ../logos_chain/conf,
  ../logos_chain/core/types,
  ../logos_chain/deployment/deployment_settings,
  ./[deployment_test_helpers, testutil]

const
  testsDir = currentSourcePath.rsplit({os.DirSep, os.AltSep}, 1)[0]
  deploymentSettingsPath = testsDir / "../config/deployment-settings.yaml"
  incompleteFixturePath = testsDir / "fixtures/deployment-settings-incomplete.yaml"
  malformedFixturePath = testsDir / "fixtures/deployment-settings-malformed.yaml"
  # Each test below changes one value of the canonical file.
  configText = staticRead("../config/deployment-settings.yaml")

proc parse(text: string): Result[DeploymentSettings, string] =
  parseDeploymentSettings(text, ".")

let canonical = parse(configText).expect("valid deployment settings")

proc writeFiles(folder: string, files: openArray[(string, string)]) =
  ## Writes `files` into `folder`, each a relative path and its text.
  for (name, text) in files:
    io2.createPath((folder / name).parentDir).expect("folder")
    io2.writeFile(folder / name, text).expect("file")

func withEraInclude(path: string): string =
  ## The canonical file with the record of era 0 replaced by `!include path`.
  configText.replace(
    configText[configText.find("  0: !V1") ..< configText.find("network:")],
    "  0: !include " & path & "\n")

func eraBlock(text: string): string =
  ## The record of era 0 in `text`, one level less indented.
  let
    first = text.find("    blend:")
    last = text.find("\nnetwork:")
  text[first .. last].unindent(4)

suite "deployment-settings":
  test "parse and validate canonical deployment-settings YAML":
    check:
      validateDeploymentSettings(canonical).isOk
      canonical.eras.len == 1
      canonical.protocolNames.kademliaProtocolName ==
        "/logos-blockchain-standalone-local/kad/1.0.0"
      canonical.protocolNames.mempoolPubsubTopic ==
        "/logos-blockchain-standalone-local/mempool/1.0.0"
      canonical.genesisPool == 50_000_000'u64
      canonical.genesisState.validGenesisTx.tx.ops.len > 0

  # Fails when a value of the era-0 record in the canonical file changes.
  # The digest comes from the encoding of Bedrock Eras with the change of
  # lips PR #529, run in Python with `hashlib.blake2b`, not from this code.
  # https://github.com/logos-co/logos-lips/pull/529
  test "the era-0 record of the canonical file has the pinned era digest":
    check era_digest(0, canonical.eras.parameters(0).encode).toHex ==
      "f102d0a06f949d1bf21e921f4fba9d2735beb58e47d378bac96ced8efefe490a"

  test "deployment-settings: mantle_tx ops and ops_proofs are block sequences":
    let
      root = parseDeploymentSettingsYaml(configText).valueOr:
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
      r.get.protocolNames.identifyProtocolName ==
        "/logos-blockchain-standalone-local/identify/1.0.0"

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
    let r = parse("plain_scalar")
    check:
      r.isErr
      "expected top-level mapping" in r.error

  test "parseDeploymentSettings: top-level must be mapping (sequence root)":
    let r = parse("- a\n- b")
    check:
      r.isErr
      "expected top-level mapping" in r.error

  # A file in the shape before eras has flat fields and no `eras`.
  test "parseDeploymentSettings rejects a file without eras":
    let r = parse(configText.replace("eras:\n", "old:\n"))
    check "missing top-level section: eras" in r.error

  test "parseDeploymentSettings: missing field of the era record":
    let r = parse(configText.replace("      uncle_reference_window_in_block: 12\n", ""))
    check "cryptarchia.uncle_reference_window_in_block (in eras.0)" in r.error

  test "parseDeploymentSettings: network not a mapping":
    let
      first = configText.find("network:")
      last = configText.find("cryptarchia:\n  gossipsub")
      r = parse(configText[0 ..< first] & "network: not a mapping\n" &
        configText[last .. ^1])
    check "expected top-level section 'network' to be a mapping" in r.error

  test "parseDeploymentSettings: non-scalar protocol names":
    for line in [
        "  kademlia_protocol_name: /", "  identify_protocol_name: /",
        "  chain_sync_protocol_name: /", "  pubsub_topic: /",
        "  gossipsub_protocol: /"]:
      let r = parse(configText.replace(line, line[0 ..< line.find(':') + 1] & " [/]\n  x: /"))
      check "missing or non-scalar" in r.error

  test "validateDeploymentSettings: empty kademlia string":
    let ds = parse(configText.replace(
        "kademlia_protocol_name: /logos-blockchain-standalone-local/kad/1.0.0",
        "kademlia_protocol_name: \"\"")).valueOr:
      check false
      return
    check "network.kademlia_protocol_name must start with '/'" in
      validateDeploymentSettings(ds).error

  test "validateDeploymentSettings: protocol without leading slash":
    let ds = parse(configText.replace(
        "kademlia_protocol_name: /logos", "kademlia_protocol_name: logos")).valueOr:
      check false
      return
    check "network.kademlia_protocol_name must start with '/'" in
      validateDeploymentSettings(ds).error

  test "parseDeploymentSettings: genesis header still uses block_root":
    let r = parse(configText.replace("body_root:", "block_root:"))
    check "block_root was renamed to body_root" in r.error

  test "parseDeploymentSettings: genesis block with a non-empty uncle list":
    let r = parse(configText.replace("uncle_headers: []", "uncle_headers: [x]"))
    check "uncle_headers must be an empty sequence" in r.error

  test "parseDeploymentSettings: mismatched genesis header body_root":
    let
      bodyRoot = configText.find("body_root: ") + "body_root: ".len
      r = parse(configText[0 ..< bodyRoot] & repeat('0', 64) &
        configText[bodyRoot + 64 .. ^1])
    check "genesis_block.header does not match" in r.error

  test "parseDeploymentSettings: mismatched genesis header slot":
    let r = parse(configText.replace("      slot: 0", "      slot: 1"))
    check "genesis_block.header does not match" in r.error

  test "parseDeploymentSettings: invalid genesis transaction rejected eagerly":
    let r = parse(configText.replace("opcode: 0", "opcode: 99"))
    check "unsupported opcode" in r.error

  # Fails when a genesis reader parses the text without the integer rule.
  test "parseDeploymentSettings: quoted opcode and zero-padded note value rejected":
    let
      opcode = parse(configText.replace("opcode: 0", "opcode: '0'"))
      value = parse(configText.replace("value: 100000", "value: 0100000"))
    check:
      "expected an opcode 0..255" in opcode.error
      "invalid unsigned integer" in value.error

  test "parseDeploymentSettings names the era and the rule of an invalid record":
    let r = parse(configText.replace("denominator: 20", "denominator: 0"))
    check "eras: entry 0: ZeroDenominator" in r.error

  test "parseDeploymentSettings reads cryptarchia.genesis_pool":
    let r = parse(configText.replace("  genesis_pool: 50000000\n", ""))
    check "missing or invalid path: cryptarchia.genesis_pool" in r.error

  test "yamlGetMap: missing key returns none":
    let root = parseDeploymentSettingsYaml(configText).valueOr:
      check false
      return
    check yamlGetPathNode(root, ["nonexistent_key"]).isNone

  test "yamlGetMap: non-mapping node returns none":
    let root = parseDeploymentSettingsYaml("hello").valueOr:
      check false
      return
    check yamlGetPathNode(root, ["x"]).isNone

  # Each test below changes one value of the era-0 record. It fails when the
  # check of that value is missing.
  test "validateDeploymentSettings rejects more than one era":
    let
      record = canonical.eras.parameters(0)
      ds = canonical.withEras([(0'u32, record), (5'u32, record)])
    check "this release supports only one era" in validateDeploymentSettings(ds).error

  test "validateDeploymentSettings rejects f without lottery constants":
    var record = canonical.eras.parameters(0)
    record.cryptarchia.slotActivationCoeff = Ratio(num: 1, den: 21)
    check "slot_activation_coeff has no lottery constants" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  test "validateDeploymentSettings rejects a leader quota of 2^20 or more":
    var record = canonical.eras.parameters(0)
    record.blend.dataReplicationFactor = (1'u64 shl 20) - 2
    check validateDeploymentSettings(canonical.withRecord(record)).isOk
    record.blend.dataReplicationFactor = (1'u64 shl 20) - 1
    check "the leader quota" in
      validateDeploymentSettings(canonical.withRecord(record)).error
    # `1 + R_D` does not fit `uint64`.
    record.blend.dataReplicationFactor = high(uint64)
    check "the leader quota" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  # Fails when the loader does not check the core quota. The devnet epoch is
  # 6000 rounds, and the quota is at a network of minimum_network_size = 2.
  test "validateDeploymentSettings rejects a core quota of 2^20 or more":
    var record = canonical.eras.parameters(0)
    # ceil(6000 * (2^20 - 1) * 1 / (3000 * 2)) = 2^20 - 1.
    record.blend.messageFrequencyPerRound = Ratio(num: (1 shl 20) - 1, den: 3000)
    check validateDeploymentSettings(canonical.withRecord(record)).isOk
    # ceil(6000 * 2^20 * 1 / (3000 * 2)) = 2^20.
    record.blend.messageFrequencyPerRound = Ratio(num: 1 shl 20, den: 3000)
    check "the core quota" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  test "validateDeploymentSettings rejects rate_num above rate_den":
    var record = canonical.eras.parameters(0)
    record.cryptarchia.rateNum = record.cryptarchia.rateDen + 1
    check "rate_num must be at most rate_den" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  test "validateDeploymentSettings rejects a reward divisor past 128 bits":
    # N_b is 300 in the canonical file. With one factor of 2^64 - 1 the
    # divisor fits 128 bits. With two it is above 2^128.
    var record = canonical.eras.parameters(0)
    record.cryptarchia.targetClaimsPerBlock = high(uint64)
    check validateDeploymentSettings(canonical.withRecord(record)).isOk
    record.cryptarchia.rateDen = high(uint64)
    check "must fit 128 bits" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  test "validateDeploymentSettings rejects an inactivity period below 2":
    var record = canonical.eras.parameters(0)
    record.cryptarchia.serviceParams[ServiceType.bn] = 1
    check "inactivity_period of BN must be at least 2" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  test "validateDeploymentSettings rejects an uncle window above ⌊0.6 k⌋":
    # k is 30 in the canonical file, so the bound is 18 blocks.
    var record = canonical.eras.parameters(0)
    record.cryptarchia.uncleReferenceWindowInBlock = 18
    check validateDeploymentSettings(canonical.withRecord(record)).isOk
    record.cryptarchia.uncleReferenceWindowInBlock = 19
    check "uncle_reference_window_in_block" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  test "validateDeploymentSettings rejects a largest proposal above 65,535 bytes":
    # A proposal is 364 + 361 · max_uncles + 16 · max_transactions bytes.
    # 364 + 361 · 11 + 16 · 3825 = 65,535.
    var record = canonical.eras.parameters(0)
    record.cryptarchia.maxUncles = 11
    record.cryptarchia.maxTransactions = 3825
    check validateDeploymentSettings(canonical.withRecord(record)).isOk
    record.cryptarchia.maxTransactions = 3826
    check "must be at most 65535 bytes" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  test "validateDeploymentSettings rejects a record that a reward claim does not fit":
    # The claim transaction is 429 bytes: 1 for the operation count, 97 for
    # the claim, 75 for the transfer and 128 for each of the two proofs.
    var record = canonical.eras.parameters(0)
    record.cryptarchia.maxTransactionsSize = 429
    check validateDeploymentSettings(canonical.withRecord(record)).isOk
    record.cryptarchia.maxTransactionsSize = 428
    check "must fit max_transactions_size" in
      validateDeploymentSettings(canonical.withRecord(record)).error
    # With no uncle, a proposal is 364 + 16 · max_transactions bytes: 444
    # bytes for 5 transactions and 428 bytes for 4.
    record = canonical.eras.parameters(0)
    record.cryptarchia.maxUncles = 0
    record.cryptarchia.maxTransactions = 5
    check validateDeploymentSettings(canonical.withRecord(record)).isOk
    record.cryptarchia.maxTransactions = 4
    check "must fit the largest block proposal" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  test "validateDeploymentSettings rejects a largest block above a 16 MiB message":
    # With 4 uncles, a block is 1808 bytes and its transactions. The message
    # adds 1 byte. 1 + 1808 + 16,775,407 = 16,777,216 = 16 MiB.
    var record = canonical.eras.parameters(0)
    record.cryptarchia.maxTransactionsSize = 16_775_407
    check validateDeploymentSettings(canonical.withRecord(record)).isOk
    record.cryptarchia.maxTransactionsSize = 16_775_408
    check "synchronization message" in
      validateDeploymentSettings(canonical.withRecord(record)).error

  # The first two tests fail when `!include` is not resolved.
  test "an included record gives the same schedule as the inline record":
    withTempDir(folder, "test_deployment_include"):
      writeFiles(folder, [
        ("main.yaml", withEraInclude("era/0.yaml")),
        ("era/0.yaml", "!V1\n" & eraBlock(configText))])
      let ds = loadDeploymentSettings(InputFile(folder / "main.yaml")).valueOr:
        check false
        return
      check ds.eras.fork_digest(0) == canonical.eras.fork_digest(0)

  # Fails when a nested path starts at the folder of the main file.
  test "a nested !include path starts at the folder of its own file":
    withTempDir(folder, "test_deployment_include"):
      writeFiles(folder, [
        ("era/0.yaml", "!V1\n" & eraBlock(configText).replace(
          "time:\n  slot_duration_in_seconds: 1", "time: !include time.yaml")),
        ("era/time.yaml", "slot_duration_in_seconds: 1\n")])
      let ds = parseDeploymentSettings(withEraInclude("era/0.yaml"), folder).valueOr:
        check false
        return
      check ds.eras.fork_digest(0) == canonical.eras.fork_digest(0)

  # Fails when a path outside the folder of the main file is rejected.
  test "!include accepts a path outside the folder and an absolute path":
    withTempDir(folder, "test_deployment_include"):
      writeFiles(folder, [
        ("era.yaml", "!V1\n" & eraBlock(configText)), ("sub/empty.yaml", "")])
      check:
        parseDeploymentSettings(
          withEraInclude("../era.yaml"), folder / "sub").isOk
        parseDeploymentSettings(
          withEraInclude(folder / "era.yaml"), folder / "sub").isOk

  test "!include rejects a missing file":
    withTempDir(folder, "test_deployment_include"):
      let r = parseDeploymentSettings(withEraInclude("missing.yaml"), folder)
      check "cannot read missing.yaml" in r.error

  # Fails when the depth is not limited: the loop then has no end.
  test "!include rejects a file that includes itself":
    withTempDir(folder, "test_deployment_include"):
      writeFiles(folder, [("loop.yaml", "!include loop.yaml\n")])
      let r = parseDeploymentSettings(withEraInclude("loop.yaml"), folder)
      check "nested deeper than 16 levels" in r.error

{.pop.}
