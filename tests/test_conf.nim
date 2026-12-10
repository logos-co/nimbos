# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[os, strutils],
  stew/io2,
  ./testutil,
  ../logos_chain/conf,
  ../logos_chain/zk/poseidon2/hasher

const
  sampleKeyHex1 = "0100000000000000000000000000000000000000000000000000000000000000"
  sampleKeyHex2 = "0200000000000000000000000000000000000000000000000000000000000000"
  overflowKeyHex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

suite "conf/leader_keys":
  test "leaderKeyFromHex accepts 64 hex, 0x prefix, upper case, and whitespace":
    let
      k1 = leaderKeyFromHex(sampleKeyHex1).expect("valid key")
      k2 = leaderKeyFromHex("0x" & sampleKeyHex1).expect("0x prefix")
      k3 = leaderKeyFromHex("0X" & sampleKeyHex1.toUpperAscii).expect("0X upper")
      k4 = leaderKeyFromHex("  " & sampleKeyHex1 & " \n").expect("whitespace")
    check:
      k1 == k2
      k1 == k3
      k1 == k4

  test "leaderKeyFromHex rejects wrong length, non-hex, and >= BN254 order":
    check:
      leaderKeyFromHex(sampleKeyHex1[0 ..< 63]).isErr
      leaderKeyFromHex(sampleKeyHex1 & "0").isErr
      leaderKeyFromHex("g" & sampleKeyHex1[1 .. ^1]).isErr
      leaderKeyFromHex(overflowKeyHex).isErr

  test "loadLeaderKeys combines --leader-key and --leader-keys-file":
    let path = getTempDir() / ("nimbos_leader_keys_test_" & $getCurrentProcessId())
    const content =
      "# test leader keys\n\n" &
      sampleKeyHex2 & "\n" &
      "  # indented comment\n"
    check io2.writeFile(path, content).isOk
    defer: discard io2.removeFile(path)

    let
      cfg = LBNodeConf(
        leaderKeys: @[sampleKeyHex1],
        leaderKeysFile: some(path),
      )
      keys = cfg.loadLeaderKeys().expect("valid leader keys")
    check:
      keys.len == 2
      keys[0] == leaderKeyFromHex(sampleKeyHex1).get()
      keys[1] == leaderKeyFromHex(sampleKeyHex2).get()

  test "loadLeaderKeys fails on missing or malformed key file":
    let missingCfg = LBNodeConf(
      leaderKeysFile: some(getTempDir() / "nimbos_leader_keys_missing_8f1c")
    )
    check missingCfg.loadLeaderKeys().isErr

    let badPath = getTempDir() / ("nimbos_leader_keys_bad_" & $getCurrentProcessId())
    check io2.writeFile(badPath, sampleKeyHex1 & "\nnot_hex\n").isOk
    defer: discard io2.removeFile(badPath)
    check LBNodeConf(leaderKeysFile: some(badPath)).loadLeaderKeys().isErr

{.pop.}
