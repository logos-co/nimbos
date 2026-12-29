# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import stint

from ../core/utils import Ratio

export Ratio

# https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/cryptarchia-total-stake-inference.md#algorithm
# The link is to Total Stake Inference 1.2.0. This code follows the change
# of lips PR #529, which is not merged:
# https://github.com/logos-co/logos-lips/pull/529
func total_stake_inference*(
    totalStakeEstimate: uint64,
    measuredDensity: uint64,
    period: uint64,
    beta: Ratio,
    f: Ratio,
): uint64 =
  ## Next-epoch total-stake estimate from the observed block density.
  # numerator = tse × ((β.den − β.num)·f.num·PERIOD + β.num·f.den·measured)
  # denominator = β.den·f.num·PERIOD
  # The result is ⌊numerator / denominator⌋, clamped to [1, 2^64 − 1]. For
  # β above 1 the numerator can be negative. The code keeps the positive and
  # the negative terms apart in unsigned 256-bit integers, and a numerator
  # of 0 or less gives 1. Each value is below 2^193.
  doAssert period > 0 and f.num > 0 and beta.den > 0
  let
    fPeriod = f.num.u256 * period.u256
    denominator = beta.den.u256 * fPeriod
    positive = denominator +
      (uint64(beta.num) * f.den).u256 * measuredDensity.u256
    negative = beta.num.u256 * fPeriod
  if negative >= positive:
    return 1
  let estimate =
    totalStakeEstimate.u256 * (positive - negative) div denominator
  min(max(estimate, static(1.u256)), static(uint64.high.u256)).truncate(uint64)

{.pop.}
