# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Gas units and the execution gas of each operation.
## Spec: [Bedrock v1.1 — Mantle Specification v1.19.0 — Gas Determination](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-v1.1-mantle-specification.md#gas-determination)

# The links in this file are to Mantle 1.19.0, the version that this code
# follows. Mantle 1.20.0 adds `fork_digest` to `MantleTx`, and this code
# does not have it yet: https://github.com/logos-co/nimbos/issues/317

{.push raises: [], gcsafe.}

import
  results,
  ../era/parameters,
  ./operations

type
  Gas* = uint64        ## execution: 1 gas = 1,000 CPU cycles; storage: 1 gas = 1 byte
  GasPrice* = uint64   ## LGO per gas unit
  GasCost* = uint64    ## LGO

  GasPrices* = object
    executionBaseFee*: GasPrice
    storageGasPrice*: GasPrice

func checkedAdd*(a, b: Gas): Opt[Gas] =
  if a > uint64.high - b: Opt.none(Gas) else: Opt.some(a + b)

func checkedMul*(a: Gas, b: GasPrice): Opt[GasCost] =
  if a != 0 and b > uint64.high div a: Opt.none(GasCost) else: Opt.some(a * b)

func execution_gas*(
    op: Op, multisigThreshold: uint16, gas: GasProfile): Opt[Gas] =
  ## The execution gas of `op` under `gas`. None when it does not fit `uint64`.
  # The channel config, withdraw and transfer gas scales with the multisig
  # threshold. The product can exceed `uint64`; Mantle Arithmetic forbids a
  # wrap:
  # https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-v1.1-mantle-specification.md#arithmetic
  let threshold = Gas(multisigThreshold)
  case op.payload.kind
  of Transfer: Opt.some(gas.transfer)
  of ChannelInscribe: Opt.some(gas.channelInscribe)
  of ChannelConfig: checkedMul(gas.channelConfig, threshold)
  of ChannelDeposit: Opt.some(gas.channelDeposit)
  of ChannelWithdraw: checkedMul(gas.channelWithdraw, threshold)
  of ChannelTransfer: checkedMul(gas.channelTransfer, threshold)
  of SdpDeclare: Opt.some(gas.sdpDeclare)
  of SdpWithdraw: Opt.some(gas.sdpWithdraw)
  of SdpActive: Opt.some(gas.sdpActive)
  of LeaderClaim: Opt.some(gas.leaderClaim)
  of ClaimPowReward: Opt.some(gas.claimPowReward)

func storage_gas*(txByteLen: int): Gas =
  Gas(txByteLen)

{.pop.}
