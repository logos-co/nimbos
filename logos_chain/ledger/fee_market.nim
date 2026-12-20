# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Spec: [Execution Market v1.3.0](https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/execution-market.md)
## Spec: [Storage Markets v1.3.0](https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/storage-markets.md)

{.push raises: [], gcsafe.}

import
  stint,
  ../core/era/parameters,
  ../core/mantle/gas,
  ../core/utils

type
  FeeMarket* = object
    ## Fee-market consensus state, one copy per ledger state.
    averageExecutionGas*: Gas ## EMA of per-block execution gas
    executionBaseFee*: GasPrice ## updated every block
    storageGasEma*: Gas ## EMA of per-epoch storage gas
    storageGasPrice*: GasPrice ## updated every epoch rotation
    storageGasConsumedInEpoch*: Gas ## running counter, reset at rotation

const
  # Both markets open at price 1:
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/execution-market.md#notation
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/storage-markets.md#protocol-constants
  GENESIS_EXECUTION_BASE_FEE = GasPrice(1)
  GENESIS_STORAGE_GAS_PRICE = GasPrice(1)

func init*(_: typedesc[FeeMarket]): FeeMarket =
  FeeMarket(
    executionBaseFee: GENESIS_EXECUTION_BASE_FEE,
    storageGasPrice: GENESIS_STORAGE_GAS_PRICE)

func gasPrices*(m: FeeMarket): GasPrices =
  GasPrices(
    executionBaseFee: m.executionBaseFee,
    storageGasPrice: m.storageGasPrice)

func emaStep(latest, previous: Gas, latestNum, den: uint32): Gas =
  ## `(latestNum * latest + (den - latestNum) * previous) div den`, so
  ## `latestNum / den` is the weight of `latest`.
  # The numerator is below 2^97. The quotient is at most the larger input,
  # so it fits `uint64`.
  let numerator = u128(latestNum) * u128(latest) +
    u128(den - latestNum) * u128(previous)
  (numerator div u128(den)).truncate(uint64)

func update_g_avg*(prev_g_avg: Gas, block_gas_used: Gas, q: Ratio): Gas =
  ## Per-block execution-gas EMA step. `q` is the weight of `prev_g_avg`.
  ## https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/execution-market.md#base-fee-update-rule
  emaStep(block_gas_used, prev_g_avg, q.den - q.num, q.den)

func update_base_fee*(
    base_fee: GasPrice, g_avg: Gas, phi: Ratio, g_target: Gas): GasPrice =
  ## Per-block base-fee update from the current gas EMA.
  ## https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/execution-market.md#base-fee-update-rule
  # Both markets round prices up, so 1 is the price floor: a step down
  # rounded down takes price 1 to 0, which no later step leaves, and gas
  # becomes free. The gas EMAs are measurements and round down: rounding
  # up holds them at 1 on an idle network.
  # The numerator is below 2^161, so it needs 256 bits.
  let
    target = u256(g_target)
    numerator = u256(base_fee) *
      (u256(phi.den - phi.num) * target + u256(phi.num) * u256(g_avg))
  # The spec at this version does not say what occurs when the new fee is
  # above `uint64`. This release keeps the low 64 bits. lips PR #393 (not
  # merged) adds a ceiling: https://github.com/logos-co/logos-lips/pull/393
  ceil_div(numerator, u256(phi.den) * target).truncate(uint64)

func update_usage*(
    total_gas_consumed, previous_usage: Gas, beta: Ratio): Gas =
  ## Per-epoch storage-gas EMA step. `beta` is the weight of the latest usage.
  ## https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/storage-markets.md#implementation
  emaStep(total_gas_consumed, previous_usage, beta.num, beta.den)

func update_storage_price*(
    prev_price: GasPrice, total_gas_consumed, usage: Gas, alpha: Ratio
): GasPrice =
  ## Per-epoch price update; `usage` is the already-updated EMA.
  ## https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/storage-markets.md#implementation
  # A zero EMA carries no demand signal, so the price is held rather than
  # clamped down.
  if usage == 0:
    return prev_price
  # The price rounds up, as in `update_base_fee`.
  # Each product is below 2^128. The sum in `ceil_div` of the last case is
  # also below 2^128, because the product is at most (2^64 - 1)^2.
  let
    consumed = u128(total_gas_consumed)
    ema = u128(usage)
    price = u128(prev_price)
    den = u128(alpha.den)
    downNum = den - u128(alpha.num)
    upNum = den + u128(alpha.num)
    comparator = den * consumed
    newPrice =
      if comparator <= downNum * ema:
        ceil_div(price * downNum, den)
      elif comparator >= upNum * ema:
        ceil_div(price * upNum, den)
      else:
        ceil_div(price * consumed, ema)
  # The spec at this version does not say what occurs when the new price is
  # above `uint64`. This release keeps the low 64 bits. lips PR #573 (not
  # merged) makes the price a `TokenValue`:
  # https://github.com/logos-co/logos-lips/pull/573
  newPrice.truncate(uint64)

func updateExecutionMarket*(
    m: FeeMarket, blockExecutionGas: Gas, p: ExecutionMarketParameters
): FeeMarket =
  ## Applies the execution market step of one block under `p`.
  # `G_target` is half of `G_max`, rounded down. `validate` makes `G_max` at
  # least 2, so `G_target` is at least 1.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/execution-market.md#notation
  let gTarget = p.maxGasPerBlock div 2
  var next = m
  next.averageExecutionGas = update_g_avg(
    m.averageExecutionGas, blockExecutionGas, p.emaSmoothingFactor)
  next.executionBaseFee = update_base_fee(
    m.executionBaseFee, next.averageExecutionGas, p.feeAdjustmentRate, gTarget)
  next

func updateStorageMarket*(m: FeeMarket, p: StorageMarketParameters): FeeMarket =
  ## Applies the storage market step at the end of an epoch under `p`;
  ## consumes and resets the epoch usage counter.
  var next = m
  next.storageGasEma = update_usage(
    m.storageGasConsumedInEpoch, m.storageGasEma, p.emaSmoothingFactor)
  next.storageGasPrice = update_storage_price(
    m.storageGasPrice, m.storageGasConsumedInEpoch, next.storageGasEma,
    p.maxAdjustmentFactor)
  next.storageGasConsumedInEpoch = 0
  next

{.pop.}
