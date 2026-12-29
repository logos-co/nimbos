# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  unittest2,
  libp2p/crypto/ed25519/ed25519,
  ./test_helpers

from ../../../logos_chain/core/utils import Ratio

func mkToken(seed: byte = 1): BlendingToken =
  var
    token = BlendingToken(
      proofOfQuota: ProofOfQuota(keyNullifier: frFromBytesLE([seed]).get),
      selectionRandomness: frFromBytesLE([seed, 7'u8]).get)
    keyBytes: array[32, byte]
  keyBytes[0] = seed
  token.signingKey = Ed25519PublicKey(data: keyBytes)
  token

suite "ledger/sdp/blend_token":
  test "digest length is a hash parameter, not a truncation":
    let data = @[byte 1, 2, 3]
    # An 8-byte digest differs from the first 8 bytes of a 32-byte digest.
    check @(blake2bShort(data, 8)) != blake2b256Hash(data)[0 ..< 8]

  test "tokenParams matches the spec examples":
    # chi = ceil(log2(5*2 + 1)) = 4 -> one digest byte.
    # threshold = chi - nu - theta = 4 - 2 - 1 = 1.
    let small = tokenParams(5, 2, 1).expect("params")
    check:
      small.byteLen == 1
      small.threshold == 1

    # chi = ceil(log2(2000*2 + 1)) = 12 -> two digest bytes.
    let wide = tokenParams(2000, 2, 1).expect("params")
    check:
      wide.byteLen == 2
      # threshold = 12 - ceil(log2(3)) - 1 = 9
      wide.threshold == 9

  test "threshold saturates at zero":
    # chi = 0, nu = ceil(log2(128)) = 7, theta = 1 -> clamped to 0.
    let params = tokenParams(0, 127, 1).expect("params")
    check:
      params.threshold == 0
      params.byteLen == 0

  test "tokenParams rejects overflowing inputs":
    check:
      tokenParams(high(uint64), 2, 1).isErr
      tokenParams(1, high(uint64), 1).isErr

  test "coreQuota rounds up":
    let half = Ratio(num: 1, den: 2)
    check:
      # C = 100 * 1/2 = 50; 50 * 2 / 7 = 14.28... -> 15.
      coreQuota(100, half, 2, 7).expect("quota") == 15
      # Exact division stays exact.
      coreQuota(100, half, 2, 10).expect("quota") == 10

  test "coreQuota rejects a quota with no uint64 image":
    # 2^62 * (2^32 - 1) * 4 overshoots 2^64 whatever the network size.
    check coreQuota(1'u64 shl 62, Ratio(num: uint32.high, den: 1), 4, 1).isErr

  # Fails with the float formula, which gives 857142857142857: the double
  # nearest 2/7 is below 2/7.
  test "coreQuota is exact where the float formula rounds down":
    # ceil(10^15 * 2 * 3 / 7).
    check coreQuota(
      1_000_000_000_000_000'u64, Ratio(num: 2, den: 7), 3, 1).expect(
        "quota") == 857_142_857_142_858'u64

  # Fails with the float formula, which gives 8138124.
  test "coreQuota is exact where the float formula rounds up":
    # 4650356 * 7 * 3 / (3 * 4) = 8138123 exactly.
    check coreQuota(4_650_356, Ratio(num: 7, den: 3), 3, 4).expect(
      "quota") == 8_138_123'u64

  test "hammingDistance is deterministic and bounded":
    let
      token = mkToken()
      randomness = frFromBytesLE([byte 9]).get
      d1 = hammingDistance(token, randomnessDigest(randomness, 2), 2)
    check:
      d1 == hammingDistance(token, randomnessDigest(randomness, 2), 2)
      d1 <= 16
      hammingDistance(token, randomnessDigest(randomness, 1), 1) <= 8

{.pop.}
