# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  unittest2,
  ../../logos_chain/ledger/stake_inference

const
  # k = 10, f = 1/2 → base period 20, TSI window 6·20 = 120 slots,
  # expected density = 120 · 1/2 = 60 blocks.
  testPeriod = 120'u64
  testBeta = Ratio(num: 1, den: 1)
  testF = Ratio(num: 1, den: 2)

# The expected values of the tests below are the result of the Total Stake
# Inference pseudocode, run in Python.
# https://github.com/logos-co/logos-lips/blob/7554dc62cf0e42eb671e5e71a018674b752cfab0/docs/blockchain/raw/cryptarchia-total-stake-inference.md#algorithm
suite "ledger/stake_inference":
  test "zero density collapses the estimate to the floor":
    check total_stake_inference(1000, 0, testPeriod, testBeta, testF) == 1

  test "high density raises the estimate":
    # measured = 2× expected doubles the estimate at beta = 1.
    check total_stake_inference(1000, 120, testPeriod, testBeta, testF) == 2000

  test "exact density keeps the estimate unchanged":
    check total_stake_inference(1000, 60, testPeriod, testBeta, testF) == 1000

  test "intermediate density lowers the estimate proportionally":
    check total_stake_inference(1000, 30, testPeriod, testBeta, testF) == 500

  test "smaller beta damps the correction":
    # measured = 2× expected at beta = 1/2: 1000 · (1/2 + 1/2 · 2) = 1500.
    check total_stake_inference(
      1000, 120, testPeriod, Ratio(num: 1, den: 2), testF) == 1500

  test "estimate at uint64.high stays in range":
    check total_stake_inference(uint64.high, 30, testPeriod, testBeta, testF) ==
      uint64.high div 2

  # Fails when `f` is truncated to `⌊f · 1000⌋ / 1000`, as before 1.3.0: that
  # gives 1_045_579_249.
  test "f = 1/30 is exact":
    check total_stake_inference(
      1_000_000_000, 7000, 194_400, Ratio(num: 1, den: 2),
      Ratio(num: 1, den: 30)) == 1_040_123_456'u64

  # Fails when the estimate is not capped: `truncate` then keeps only the
  # low 64 bits.
  test "an estimate above uint64 is capped at 2^64 - 1":
    check total_stake_inference(uint64.high, 240, testPeriod, testBeta, testF) ==
      uint64.high

  # Guards the unsigned subtraction: fails when the negative term of a beta
  # above 1 wraps.
  test "beta above 1 with a negative numerator gives the floor":
    check total_stake_inference(
      1000, 10, testPeriod, Ratio(num: 2, den: 1), testF) == 1

  # Fails when the negative term is not subtracted: that gives 4333.
  test "beta above 1 with a positive numerator":
    # 1000 · (−120 + 200) div 120.
    check total_stake_inference(
      1000, 50, testPeriod, Ratio(num: 2, den: 1), testF) == 666

{.pop.}
