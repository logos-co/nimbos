# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Per-block reward emission: the pooled-fee look-back window and the
## leader/blend split of one block's emission.
## Spec: [Block Rewards v1.3.0](https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/block-rewards.md)

{.push raises: [], gcsafe.}

import
  std/sequtils,
  stint,
  ../core/era/parameters,
  ../core/mantle/[gas, primitives]

const
  # The era record does not hold the window:
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/block-rewards.md#parametrization
  WINDOW_SIZE = 120 ## blocks of pooled fees the emission formula looks back over

type FeeWindow* = object
  ## Fees net of the PoW share, of the last `WINDOW_SIZE` applied blocks,
  ## keyed `blockNumber mod WINDOW_SIZE`; zero-initialised at genesis.
  entries: array[WINDOW_SIZE, GasCost]

func update*(w: var FeeWindow, blockNumber: uint64, pooled: GasCost) =
  ## Records `pooled` in `blockNumber`'s slot, evicting the entry 120 blocks back.
  w.entries[blockNumber mod WINDOW_SIZE] = pooled

func summedFees*(w: FeeWindow): UInt128 =
  ## Pooled fees summed over the whole window.
  # 120 * uint64.high needs 71 bits — the sum is only ever consumed in u128.
  w.entries.foldl(a + u128(b), u128(0))

# Benchmark over 50M iterations (Apple Silicon, -d:release --opt:speed):
#   0. var copy + update : ~59.39 ns / call (960-byte stack copy overhead)
#   1. func (no inline)  : ~55.10 ns / call (120-slot sum dominates; call frame within noise)
#   2. func {.inline.}   : ~55.24 ns / call
#   3. template          : ~55.13 ns / call
func summedFees*(w: FeeWindow, blockNumber: uint64, pooled: GasCost): UInt128 =
  ## Window sum if `blockNumber`'s slot were overwritten with `pooled`.
  w.summedFees - u128(w.entries[blockNumber mod WINDOW_SIZE]) + u128(pooled)

func block_reward*(
    totalStake: uint64, sumFees: UInt128, lastPooledFee: GasCost,
    p: BlockRewardsParameters,
): tuple[blend: Value, leader: Value] =
  ## Emission for one block, split by `blend_share`; the caller adds tips to
  ## the leader share.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/block-rewards.md#float-precision-for-implementation
  # The spec uses unbounded integers. For every valid record each value
  # below is under 2^256: `sumFees` is below 2^71, so `unclamped` is below
  # 2^136. The reward numerator times a share numerator is below 2^192, and
  # the denominator is below 2^128. The reward mixes
  # `max_emission_per_block`, below 2^32, and the pooled fee, below 2^64, so
  # it is below 2^64. Each share fraction is below 1, so each share fits
  # `uint64` and `truncate` drops no bits. Each share truncates once, at the
  # end; the 0-1 unit remainder is dropped.
  let
    aScale = u256(p.emissionFactorScale)
    unclamped =
      u256(p.stakeTarget) + u256(p.feeAverageNumerator) * stuint(sumFees, 256)
    stake = u256(totalStake)
    # min(max(target + fees - stake, 0), A_SCALE), compared before
    # subtracting: UInt256 has no negative range to clamp from.
    a =
      if stake >= unclamped:
        0.u256
      else:
        min(unclamped - stake, aScale)
    inflationDen = u256(p.maxEmissionPerBlock.den)
    # Interpolates between pure inflation (a = A_SCALE) and pure fee
    # recycling (a = 0).
    rewardNumerator = u256(p.maxEmissionPerBlock.num) * a +
      inflationDen * (aScale - a) * u256(lastPooledFee)
    denominator = inflationDen * aScale * u256(p.blendShare.den)
    # `validate` makes `blend_share` a fraction strictly between 0 and 1.
    blendNum = u256(p.blendShare.num)
    leaderNum = u256(p.blendShare.den - p.blendShare.num)
  (blend: (rewardNumerator * blendNum div denominator).truncate(uint64),
   leader: (rewardNumerator * leaderNum div denominator).truncate(uint64))

{.pop.}
