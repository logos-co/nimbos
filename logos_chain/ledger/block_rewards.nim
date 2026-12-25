# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Per-block reward emission: the pooled-fee look-back window and the
## leader/blend split of one block's emission.
## Spec: [Block Rewards](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/block-rewards.md)

{.push raises: [], gcsafe.}

import
  std/sequtils,
  stint,
  ../core/mantle/[gas, primitives]

const
  # Parameter values:
  # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/block-rewards.md#parametrization
  WINDOW_SIZE = 120 ## blocks of pooled fees the emission formula looks back over
  # Names verbatim from the spec's integer formulation:
  # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/block-rewards.md#float-precision-for-implementation
  A_SCALE = u128(120_000_000)
  FEE_AVG_NUMERATOR = u128(10_512)
  # Not one fraction: the numerator scales the inflation branch, the
  # denominator scales the fee-recycle branch.
  INFLATION_NUMERATOR = u128(62_500)
  INFLATION_DENOMINATOR = u128(657)
  STAKE_TARGET = u128(3_000_000_000)
  LEADER_SHARE_NUMERATOR = u128(4)
  BLEND_SHARE_NUMERATOR = u128(6)
  SHARE_DENOMINATOR = u128(10)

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
    totalStake: uint64, sumFees: UInt128, lastPooledFee: GasCost
): tuple[blend: Value, leader: Value] =
  ## Emission for one block, split 40/60; the caller adds tips to the leader share.
  let
    unclamped = STAKE_TARGET + FEE_AVG_NUMERATOR * sumFees
    stake = u128(totalStake)
    # min(max(target + fees - stake, 0), A_SCALE), compared before
    # subtracting: UInt128 has no negative range to clamp from.
    a =
      if stake >= unclamped:
        u128(0)
      else:
        min(unclamped - stake, A_SCALE)
    # Interpolates between pure inflation (a = A_SCALE) and pure fee
    # recycling (a = 0).
    rewardNumerator = INFLATION_NUMERATOR * a +
      INFLATION_DENOMINATOR * (A_SCALE - a) * u128(lastPooledFee)
  const shareDenominator = INFLATION_DENOMINATOR * A_SCALE * SHARE_DENOMINATOR
  # rewardNumerator caps at INFLATION_DENOMINATOR * A_SCALE * uint64.high
  # (a = 0, the whole u64 range pooled), so a share fraction below one keeps
  # each share inside uint64: the truncations cannot drop bits.
  static:
    doAssert LEADER_SHARE_NUMERATOR < SHARE_DENOMINATOR
    doAssert BLEND_SHARE_NUMERATOR < SHARE_DENOMINATOR
  # Each share truncates once, at the end; the 0-1 unit remainder is dropped.
  (blend: (rewardNumerator * BLEND_SHARE_NUMERATOR div shareDenominator)
     .truncate(uint64),
   leader: (rewardNumerator * LEADER_SHARE_NUMERATOR div shareDenominator)
     .truncate(uint64))

{.pop.}
