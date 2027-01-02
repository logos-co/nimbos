# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Shared fixtures for the consensus test suites.

{.push raises: [], gcsafe.}

import
  std/sequtils,
  stew/endians2,
  stint,
  libp2p/crypto/ed25519/ed25519,
  ../../logos_chain/core/mantle/[primitives, proofs, utxo],
  ../../logos_chain/core/era/schedule,
  ../../logos_chain/ledger/[mantle_state, types],
  ../../logos_chain/zk/poseidon2/hasher,
  ../core/era/era_test_records

from ../../logos_chain/core/crypto/types import Bn254POrder, ZkPublicKey
from ../../logos_chain/ledger/ledger import fromGenesis, fromUtxos, LedgerState
from ./sdp/test_helpers import testSdpRegistry
from ../../logos_chain/core/types import blockId, createGenesisHeader
from ../testutil import testValidGenesisTx

func testEraRecord*(): EraParameters =
  ## A valid era record with phases 3/3/4 over ⌊k/f⌋ = 10 (k = 1,
  ## f = 1/10), so an epoch is 100 slots. The learning rate is 1.
  # The gas profile holds the values of the Gas Determination table, so the
  # gas of each test transaction does not depend on the deployment. The
  # Blend difficulty uses a reference load of 512 transactions per block.
  var record = validRecord
  record.cryptarchia.securityParam = 1
  record.cryptarchia.slotActivationCoeff = Ratio(num: 1, den: 10)
  record.cryptarchia.learningRate = Ratio(num: 1, den: 1)
  record.gasProfile.channelConfig = 59
  record.gasProfile.channelInscribe = 59
  record.gasProfile.channelWithdraw = 59
  record.gasProfile.channelTransfer = 59
  record.gasProfile.sdpDeclare = 649
  record.gasProfile.claimPowReward = 590
  record.cryptarchia.targetTransactionsPerBlock = 512
  record

func testEras*(record = testEraRecord()): EraSchedule =
  ## One era of `record`, starting at time 0.
  EraSchedule.init(
    [(EpochNumber(0), record)], default(BlockId), 0).expect("valid record")

template testErasWith*(body: untyped): EraSchedule =
  ## `testEras` of `testEraRecord`, after `body` changes its `record`.
  block:
    var record {.inject.} = testEraRecord()
    body
    testEras(record)

template twoErasWith*(body: untyped): EraSchedule =
  ## Era 0 of `testEraRecord`, then from epoch 2 an era of `testEraRecord`
  ## after `body` changes its `record`. Era 1 starts at slot 200.
  block:
    var record {.inject.} = testEraRecord()
    body
    EraSchedule.init(
      [(EpochNumber(0), testEraRecord()), (EpochNumber(2), record)],
      default(BlockId), 0).expect("valid records")

func twoEras*(): EraSchedule =
  ## Era 0 of `testEraRecord`, then from epoch 2 an era with phases 1/1/8
  ## and a learning rate of 1/2. Epochs are 100 slots in both eras, so era 1
  ## starts at slot 200.
  var record = testEraRecord()
  record.cryptarchia.epochConfig = [1'u8, 1, 8]
  record.cryptarchia.learningRate = Ratio(num: 1, den: 2)
  EraSchedule.init(
    [(EpochNumber(0), testEraRecord()), (EpochNumber(2), record)],
    default(BlockId), 0).expect("valid records")

const
  testGasProfile* = testEraRecord().gasProfile
    ## The gas profile of `testLedgerConfig`: the Gas Determination values.
  testBlockRewards* = testEraRecord().blockRewards
    ## The block rewards of `testLedgerConfig`.
  # f = 1/10 keeps the lottery-constants lookup satisfied (standalone entry);
  # no faucet, so total stake is the plain UTXO sum.
  testLedgerConfig* = LedgerConfig(
    eras: testEras(),
    faucetPk: Opt.none(ZkPublicKey),
    uncleWindowSlots: 20, # keeps the uncle window inside the 60-slot test phases
    # N_b = 100 * 1 div 10 = 10. The reward per claim at genesis is
    # 1_000_000 * 1 div (1 * 10 * 10) = 10_000.
    pow: PowRewardConfig(
      genesisPool: 1_000_000,
      rateNum: 1,
      rateDenominator: 100.u128,
      powShare: 10,
      shareDen: 100,
      rewardTargetCap: Bn254POrder shr 1, # about half of all tickets pass
      rewardTargetFloor: stuint(9, 512), # max(1, ceil(9 / (10 - 9)))
      emaSmoothingFactor: stuint(9, 512),
      emaSmoothingPrecision: stuint(10, 512),
      targetClaimsPerBlock: stuint(10, 512),
      window: 50)) # shorter than the 100-slot test epoch

func testLedgerConfigOf*(record: EraParameters): LedgerConfig =
  ## `testLedgerConfig` with `record` as the record of its one era.
  var cfg = testLedgerConfig
  cfg.eras = testEras(record)
  cfg

func fe*(n: uint64): FieldElement =
  ## Small-integer field element for test vectors.
  frFromBytesLE(n.toBytesLE).expect("8 bytes < order")

func seedChannelNotes*(
    owners: openArray[tuple[note: Utxo, channel: ChannelId]]
): ChannelNotes =
  ## Registry with each note owned by its paired channel.
  var notes = ChannelNotes.init()
  for (note, channel) in owners:
    notes = notes.registerChannelNote(note.id, channel).expect("fresh note")
  notes

proc seedMantle*(
    cid: ChannelId,
    keys: openArray[Ed25519PublicKey],
    owned: openArray[Utxo] = [],
    transferThreshold = TransferThreshold(2),
): MantleState =
  ## One channel under `cid` with `keys` accredited and `owned` as its notes.
  MantleState(
    channels: HashTrieMap[ChannelId, ChannelState].init().insert(
      cid,
      ChannelState(
        accreditedKeys: @keys,
        configurationThreshold: 2,
        transferThreshold: transferThreshold,
      ),
    ),
    channelNotes: seedChannelNotes(owned.mapIt((note: it, channel: cid))),
  )

func twoOfTwo*(kp1, kp2: EdKeyPair, txHash: Hash32): ChannelMultiSigProof =
  ## 2-of-2 multisig proof over `txHash` from keys at indexes 0 and 1.
  ChannelMultiSigProof(
    signatures: @[sign(kp1.seckey, txHash), sign(kp2.seckey, txHash)],
    indexes: @[ChannelKeyIndex(0), ChannelKeyIndex(1)],
  )

proc mkState*(
    utxos: openArray[Utxo] = [], cfg = testLedgerConfig): LedgerState =
  ## A state seeded with `utxos` under `cfg`, with a zero epoch nonce.
  LedgerState.fromUtxos(
    utxos, default(FieldElement), testSdpRegistry(), cfg).expect("seed")

var defaultGenesisLedgerStateCache: LedgerState
var hasDefaultGenesisLedgerStateCache = false

proc testGenesisLedgerState*(): LedgerState =
  ## Cached pristine LedgerState at genesis, returned by copy (safe for local mutation).
  {.gcsafe.}:
    if not hasDefaultGenesisLedgerStateCache:
      defaultGenesisLedgerStateCache = LedgerState.fromGenesis(
        testValidGenesisTx(), blockId(createGenesisHeader(testValidGenesisTx())),
        default(FieldElement), testSdpRegistry(), testLedgerConfig
      ).expect("genesis state")
      hasDefaultGenesisLedgerStateCache = true
    defaultGenesisLedgerStateCache

func acceptAllZkSig*(
    proof: ZkSigProof, txHash: Hash32, publicKeys: openArray[ZkPublicKey]
): Result[void, LedgerError] =
  ## Permissive stub for tests exercising ledger/proposal logic without Groth16 proofs.
  ok()

{.pop.}
