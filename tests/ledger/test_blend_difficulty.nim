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
  stint,
  ../../logos_chain/core/era/parameters,
  ../../logos_chain/ledger/epoch_state,
  ./test_helpers

from ../../logos_chain/core/crypto/types import Bn254POrder

const
  # The record of `testLedgerConfig`: a reference load of 512 transactions
  # per block, alpha = 1/2, a base of ⌊p / 2^19⌋ and a step of 2.
  testCryptarchia = testEraRecord().cryptarchia
  targetTxs = testCryptarchia.targetTransactionsPerBlock

func fieldElement(decimal: string): FieldElement =
  frFromDecimal(decimal).expect("below the field modulus")

suite "ledger/blend_difficulty — integer_nth_root":
  test "exact floor around a perfect square":
    let k = 123_456_789'u64.to(BlendInt)
    check:
      integer_nth_root(k * k, 2) == k
      integer_nth_root(k * k - BlendInt.one, 2) == k - BlendInt.one
      integer_nth_root(k * k + BlendInt.one, 2) == k

  test "degenerate inputs":
    check:
      integer_nth_root(BlendInt.zero, 2) == BlendInt.zero
      integer_nth_root(BlendInt.one, 2) == BlendInt.one
      integer_nth_root(8'u64.to(BlendInt), 1) == 8'u64.to(BlendInt)

  test "a 512-bit square keeps the exact floor":
    let k = (BlendInt.one shl 256) - BlendInt.one
    check:
      integer_nth_root(k * k, 2) == k
      integer_nth_root(k * k - BlendInt.one, 2) == k - BlendInt.one

  test "a power-of-two radicand":
    let k = BlendInt.one shl 255
    check integer_nth_root(k * k, 2) == k

  # Fails when the width cannot hold the largest radicand of a valid record:
  # the base ⌊p / 2⌋, a = b = 4, T = blocks = 2^64 - 1 and one transaction.
  # The radicand has 1523 bits.
  test "the largest radicand keeps the exact floor":
    let
      den = uint64.high.to(BlendInt) * uint64.high.to(BlendInt)
      x = stuint(Bn254POrder shr 1, BlendInt.bits).pow(4) * den.pow(4)
    check integer_nth_root(x, 4) == BlendInt.fromDecimal(
      "372409154608491405092423660367570859315401654708055747021214" &
      "7284665594586089940160396917186367405468195394211020800")

suite "ledger/blend_difficulty — retarget controller":
  # A load is the pair of blocks and txs. The reference ratio is
  # txs == targetTxs * blocks.
  let base = blendDifficultyBase(testCryptarchia)

  test "the reference load sits at the baseline":
    check compute_epoch_blend_difficulty(
      EpochLoad(blocks: 7, txs: 7 * targetTxs), base, testCryptarchia) == base

  test "no load eases as far as the clamp allows":
    # 2 * base stays below the modulus, so the field addition below is
    # the integer doubling.
    check compute_epoch_blend_difficulty(
      EpochLoad(txs: 0), base, testCryptarchia) == base + base

  test "a quarter of the reference load hits the upward clamp":
    # target = base * 2 exactly, which is the clamp ceiling.
    check compute_epoch_blend_difficulty(
      EpochLoad(blocks: 4, txs: targetTxs), base, testCryptarchia) ==
      base + base

  test "heavy load hits the downward clamp":
    # Load ratio 4 gives target = base div 2 = the clamp floor exactly;
    # ratio 16 gives base div 4, clamped up to the same floor.
    let
      atFloor = compute_epoch_blend_difficulty(
        EpochLoad(blocks: 1, txs: 4 * targetTxs), base, testCryptarchia)
      clamped = compute_epoch_blend_difficulty(
        EpochLoad(blocks: 1, txs: 16 * targetTxs), base, testCryptarchia)
    check:
      atFloor == clamped
      atFloor != base

  test "the result is capped below the field modulus":
    let previous = frFromBytesLE((Bn254POrder - 1.u256).toBytesLE()).expect(
      "below the field modulus")
    check compute_epoch_blend_difficulty(
      EpochLoad(txs: 0), previous, testCryptarchia) == previous

  # Fails when the exponent is fixed at 1/2: alpha = 1/3 here. The base
  # cubed does not fit 512 bits.
  test "the damping exponent comes from the record":
    var c = testCryptarchia
    c.targetTransactionsPerBlock = 130
    c.dampingDenOffset = 2
    # 100 transactions in one block, T = 130, a = 1 and b = 3.
    check compute_epoch_blend_difficulty(
      EpochLoad(blocks: 1, txs: 100), base, c) == fieldElement(
        "45564026819302302696789746219917557929167558179242643407314114070083302")

  # Fails when the reference load is fixed: with 512 the ratio 3/512 hits
  # the upward clamp.
  test "the reference load comes from the record":
    var c = testCryptarchia
    c.targetTransactionsPerBlock = 2
    check compute_epoch_blend_difficulty(
      EpochLoad(blocks: 1, txs: 3), base, c) == fieldElement(
        "34087515768761518958317237943994943069916792313008831848771918837262511")

suite "ledger/blend_difficulty — load tracking":
  test "blocks and transactions accumulate":
    var d = TxDensity()
    d = d.recordBlock(3)
    d = d.recordBlock(0)
    d = d.recordBlock(7)
    check:
      d.currentEpoch == EpochLoad(blocks: 3, txs: 10)
      d.lastClosedEpoch.isNone
      d.lastClosedOrEmpty() == EpochLoad()

  test "closing moves the totals and resets the open epoch":
    var d = TxDensity()
    d = d.recordBlock(5)
    d = d.closeEpoch()
    check:
      d.lastClosedOrEmpty() == EpochLoad(blocks: 1, txs: 5)
      d.currentEpoch == EpochLoad()
    # A second close with no blocks reads as a skipped epoch.
    d = d.closeEpoch()
    check d.lastClosedOrEmpty() == EpochLoad()

  test "transaction totals accept the full uint64 range":
    # Overflow past the range is a checked invariant, not a saturation.
    # The boundary itself is representable and must count normally.
    var d = TxDensity()
    d = d.recordBlock(high(uint64))
    d = d.recordBlock(0)
    check d.currentEpoch == EpochLoad(blocks: 2, txs: high(uint64))

suite "ledger/blend_difficulty — epoch timing":
  # testEras: 100-slot epochs.
  let base = blendDifficultyBase(testCryptarchia)

  proc genesisTracker(): EpochTracker =
    genesisEpochTracker(fe(7), fe(9), 1000, testLedgerConfig).expect(
      "supported f")

  test "genesis seeds both epochs with the base value":
    let t = genesisTracker()
    check:
      t.activeEpoch.powBlendDifficulty == base
      t.nextEpoch.powBlendDifficulty == base

  test "epoch 2's value derives from epoch 0's load":
    var t = genesisTracker()
    t = t.recordBlockTxs(700)
    t = t.recordBlockTxs(700)
    # Cross into epoch 1: epoch 1 keeps the base, epoch 2 is seeded from
    # epoch 0's closed load and epoch 1's value.
    let advanced = t.advanceEpochs(105, fe(9), testLedgerConfig).expect(
      "advance to epoch 1")
    check:
      advanced.activeEpoch.epoch == 1
      advanced.activeEpoch.powBlendDifficulty == base
      advanced.nextEpoch.powBlendDifficulty ==
        compute_epoch_blend_difficulty(
          EpochLoad(blocks: 2, txs: 1400), base, testCryptarchia)
      advanced.txDensity.lastClosedOrEmpty() ==
        EpochLoad(blocks: 2, txs: 1400)
      advanced.txDensity.currentEpoch == EpochLoad()

  test "skipped epochs compound one clamp step per epoch":
    var t = genesisTracker()
    t = t.recordBlockTxs(50)
    # Jump from epoch 0 straight into epoch 3: epochs 1 and 2 close empty.
    let
      advanced = t.advanceEpochs(305, fe(9), testLedgerConfig).expect(
        "advance to epoch 3")
      d2 = compute_epoch_blend_difficulty(
        EpochLoad(blocks: 1, txs: 50), base, testCryptarchia)
      d3 = compute_epoch_blend_difficulty(EpochLoad(), d2, testCryptarchia)
    check:
      advanced.activeEpoch.epoch == 3
      advanced.activeEpoch.powBlendDifficulty == d3
      advanced.nextEpoch.powBlendDifficulty ==
        compute_epoch_blend_difficulty(EpochLoad(), d3, testCryptarchia)
      advanced.txDensity.lastClosedOrEmpty() == EpochLoad()

  # Fails when the rotation reads a fixed reference load: with 512 the
  # value is 66797616186032944403828142533133774073939100343066511058649304768602931.
  test "the rotation reads the reference load of the record":
    var record = testEraRecord()
    record.cryptarchia.targetTransactionsPerBlock = 130
    let cfg = testLedgerConfigOf(record)
    var t = genesisEpochTracker(fe(7), fe(9), 1000, cfg).expect("supported f")
    # Two blocks of epoch 0, with 200 transactions each.
    t = t.recordBlockTxs(200)
    t = t.recordBlockTxs(200)
    let advanced = t.advanceEpochs(105, fe(9), cfg).expect("advance to epoch 1")
    check advanced.nextEpoch.powBlendDifficulty == fieldElement(
      "33658724916482295030892204728566085139336304362681524999085131963837231")

  test "trackers fork by value — counting in one leaves the other alone":
    let
      t = genesisTracker()
      branch = t.recordBlockTxs(9)
    check:
      t.txDensity.currentEpoch == EpochLoad()
      branch.txDensity.currentEpoch == EpochLoad(blocks: 1, txs: 9)

{.pop.}
