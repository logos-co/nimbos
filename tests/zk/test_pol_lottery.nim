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
  unittest2,
  stew/endians2,
  ../../logos_chain/core/crypto/types,
  ../../logos_chain/zk/pol_lottery,
  ../../logos_chain/zk/poseidon2/hasher,
  ./prover_helpers

func fr(hex: string): FieldElement {.raises: [ValueError].} =
  frFromBytesLE(UInt256.fromHex(hex).toBytesLE).expect("below BN254 order")

template checkPinnedConstants(fDen: uint32, t0Hex, t1Hex: string) =
  # At total stake 1, t₀ = ⌊T₀/1⌋ = T₀ and t₁ = p − ⌊T₁/1⌋ — directly
  # checkable against the spec-appendix hex.
  let
    pMinusT1 = Bn254POrder - UInt256.fromHex(t1Hex)
    values = lottery_constants(
      Ratio(num: 1, den: fDen), 1).expect("supported f")
  check:
    values.t0 == fr(t0Hex)
    values.t1 == frFromBytesLE(pMinusT1.toBytesLE).expect("below order")

suite "zk/pol_lottery":
  test "lottery values for f = 1/30, total stake 1000":
    let values = lottery_constants(
      Ratio(num: 1, den: 30), 1000).expect("supported f")
    check:
      values.t0 == fr(
        "0x6b83fe55f9383508b9bbe2d335e8e78d9c133ce0554b4f251b0ca3b6be8c")
      values.t1 == fr(
        "0x30644e7269c19af80558c2b75767747a6fa9f2beb0e87df2e51121184e5e6c17")

  test "f = 1/10 constants reproduce at total stake 1":
    checkPinnedConstants(
      10,
      "0x5193d04d01fb16d1b9c55677fc83950d1cf88207f4a5756431fde6db9ab1768",
      "0x44c2a290c72d4dc7d6e514a4b9683cc6e7c15e64f0f59482ec7d3f5906784a")

  test "f = 1/20 constants reproduce at total stake 1":
    checkPinnedConstants(
      20,
      "0x27b6fe27507c9b4c92e52e804ac89cdfa0b6c31ea2ff88ed3cd63792906e352",
      "0x104bfd09ebdd01fb0bbbf222248a8a067df6f05cf20eb1b17ec2a9284e6a0f")

  test "unsupported f is rejected":
    check lottery_constants(Ratio(num: 2, den: 30), 1000).isErr

  test "evalLottery matches threshold ordering and rejects zero stake":
    let
      values = lottery_constants(
        NonNegativeRatio(num: 1, den: 10), 100).expect("supported f")
      nonce = fr("42")
      noteId = fr("7")
      sk = fr("99")
    # Zero value yields threshold 0, so ticket < 0 is always false.
    check not evalLottery(nonce, 1, noteId, sk, 0, values.t0, values.t1)
    # With v = 100 (100% of totalStake = 100), threshold ≈ f * p (~10% of p),
    # so scanning a small slot window finds both winning and losing slots.
    var wins = 0
    for s in 1'u64 .. 40'u64:
      if evalLottery(nonce, s, noteId, sk, 100, values.t0, values.t1):
        inc wins
    check:
      wins > 0
      wins < 40
      evalLottery(nonce, 1, noteId, sk, 100, values.t0, values.t1) ==
        evalLottery(nonce, 1, noteId, sk, 100, values.t0, values.t1)

  test "nonceContribution and rewardVoucher are deterministic and input-sensitive":
    let
      c1 = nonceContribution(10, fr("1"), fr("2"))
      cm1 = rewardVoucher(fr("123"))
    check:
      c1 == nonceContribution(10, fr("1"), fr("2"))
      c1 != nonceContribution(11, fr("1"), fr("2"))
      c1 != nonceContribution(10, fr("3"), fr("2"))
      c1 != nonceContribution(10, fr("1"), fr("4"))
      cm1 == rewardVoucher(fr("123"))
      cm1 != rewardVoucher(fr("124"))
      cm1 != default(FieldElement)

  test "evalLottery and nonceContribution match the PoL circuit fixture":
    let
      p = polFixtureInput()
      signals = fixtureSignals(Circuit.Pol)
      pk = zkPublicKeyFromSecret(p.secretKey)
      noteIdTag = frFromBytesLE("NOTE_ID_V1".toOpenArrayByte(0, 9)).get
      noteId = Poseidon2Hasher.digest([
        noteIdTag,
        p.noteTxHash,
        frFromBytesLE(p.noteOutputNumber.toBytesLE).get,
        frFromBytesLE(p.noteValue.toBytesLE).get,
        pk,
      ])
    check:
      evalLottery(
        p.epochNonce, p.slotNumber, noteId, p.secretKey,
        p.noteValue, p.lottery0, p.lottery1)
      nonceContribution(p.slotNumber, noteId, p.secretKey) == signals[0]

  test "rewardVoucher matches the PoC circuit fixture root":
    let poc = pocFixtureInput()
    var cur = rewardVoucher(poc.secretVoucher)
    for i in 0 ..< TreeDepth:
      let
        sib = poc.voucherPath.siblings[i]
        sibLeft = poc.voucherPath.selectors[TreeDepth - 1 - i]
      cur =
        if sibLeft: Poseidon2Hasher.compress(sib, cur)
        else: Poseidon2Hasher.compress(cur, sib)
    check cur == poc.voucherRoot

{.pop.}
