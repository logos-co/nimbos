# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

# Without `gcsafe`: the YAML loader is not GC-safe.
{.push raises: [].}
{.used.}

import
  std/strutils,
  unittest2,
  results,
  ../logos_chain/deployment/[deployment_settings_helpers, era_schedule],
  ./core/era/era_test_records

const
  fixtureText = staticRead("fixtures/era-schedule.yaml")
  era0Text = fixtureText.substr(fixtureText.find("  0: !V1"))

func eraText(epoch: int): string =
  ## The era of the fixture under the key `epoch`.
  era0Text.replace("  0: !V1", "  " & $epoch & ": !V1")

proc parseText(text: string): Result[seq[EraEntry], string] =
  parseEraSchedule(? parseDeploymentSettingsYaml(text))

suite "deployment/era_schedule":
  # Fails when a YAML path is mapped to the wrong field.
  test "parseEraSchedule reads every field of the fixture":
    var expected = interopRecord
    expected.cryptarchia.epochConfig[0] = 112
    expected.cryptarchia.epochConfig[1] = 113
    expected.mempool.transactionTtlInSeconds = 143
    expected.mempool.retirementGraceInSeconds = 144
    let entries = parseText(fixtureText).get
    check:
      entries.len == 1
      entries[0].firstEpoch == 0
      entries[0].parameters == expected

  # Each test below fails when the parser accepts the bad input or does not
  # name the YAML path of the bad field.
  test "parseEraSchedule rejects a missing field":
    const text = """
eras:
  0: !V1
    time:
      slot_duration_in_seconds: 1
"""
    check parseText(text).error.contains(
      "blend.common.num_blend_layers (in eras.0)")

  test "parseEraSchedule rejects 300 for a uint8 field":
    let text = fixtureText.replace("max_uncles: 24", "max_uncles: 300")
    check parseText(text).error.contains(
      "cryptarchia.max_uncles exceeds 8 bits: 300 (in eras.0)")

  test "parseEraSchedule rejects a record without the !V1 tag":
    let text = fixtureText.replace("0: !V1", "0:")
    check parseText(text).error.contains("expected tag !V1 at eras.0")

  test "parseEraSchedule rejects two service_params entries":
    const entry = "          - inactivity_period: 20\n"
    let text = fixtureText.replace(entry, entry & entry)
    check parseText(text).error.contains(
      "cryptarchia.sdp_config.service_params (in eras.0)")

  test "parseEraSchedule rejects 2^128 for a UInt128 field":
    let text = fixtureText.replace(
      "core_handshake_deadline_in_rounds: 10",
      "core_handshake_deadline_in_rounds: 340282366920938463463374607431768211456")
    check parseText(text).error.contains(
      "below 2^128 at blend.core.core_handshake_deadline_in_rounds")

  test "parseEraSchedule rejects an epoch key that is not decimal digits":
    let text = fixtureText.replace("0: !V1", "+0: !V1")
    check parseText(text).error.contains("expected an epoch number at eras.+0")

  test "parseEraSchedule rejects an epoch key past 32 bits":
    let text = fixtureText.replace("0: !V1", "4294967296: !V1")
    check parseText(text).error.contains("eras.4294967296 exceeds 32 bits")

  # Fails when the parser reads the keys in hash order, not file order.
  test "parseEraSchedule reads the eras in the order of the file":
    let entries = parseText("eras:\n" & eraText(0) & eraText(5) & eraText(9)).get
    check:
      entries.len == 3
      entries[0].firstEpoch == 0
      entries[1].firstEpoch == 5
      entries[2].firstEpoch == 9

  test "parseEraSchedule rejects eras that are not in increasing order":
    check parseText("eras:\n" & eraText(5) & eraText(0)).error.contains(
      "eras.0 must come after epoch 5")

  test "parseEraSchedule rejects a quoted integer or a leading zero":
    for bad in ["'42'", "\"42\"", "042"]:
      let text = fixtureText.replace(
        "slot_duration_in_seconds: 42", "slot_duration_in_seconds: " & bad)
      check parseText(text).error.contains(
        "expected non-negative integer at time.slot_duration_in_seconds")

  test "parseEraSchedule rejects a quoted epoch key":
    let text = fixtureText.replace("0: !V1", "'0': !V1")
    check parseText(text).error.contains("expected an epoch number at eras.0")

  test "parseEraSchedule rejects a quoted UInt128 field":
    let text = fixtureText.replace(
      "core_handshake_deadline_in_rounds: 10",
      "core_handshake_deadline_in_rounds: '10'")
    check parseText(text).error.contains(
      "below 2^128 at blend.core.core_handshake_deadline_in_rounds")

  # Fails when the parser reads the content of a node that is not a scalar.
  test "parseEraSchedule rejects a list for a UInt128 field":
    let text = fixtureText.replace(
      "core_handshake_deadline_in_rounds: 10",
      "core_handshake_deadline_in_rounds: [10]")
    check parseText(text).error.contains(
      "below 2^128 at blend.core.core_handshake_deadline_in_rounds")

{.pop.}
