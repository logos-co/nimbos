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
  bearssl/rand,
  libp2p/crypto/ed25519/ed25519,
  ../../logos_chain/ledger/ledger,
  ../../logos_chain/core/era/schedule,
  ../../logos_chain/core/types,
  ../../logos_chain/core/crypto/hashing,
  ../zk/zksign_helpers,
  ./sdp/test_helpers,
  ./test_helpers,
  ../core/mantle/test_helpers

const
  # The market sections of `testLedgerConfig`: the values of the spec tables.
  testExecution = testEraRecord().executionMarket
  testStorage = testEraRecord().storageMarket
  specQ = testExecution.emaSmoothingFactor
  specPhi = testExecution.feeAdjustmentRate
  specTarget = testExecution.maxGasPerBlock div 2
  specBeta = testStorage.emaSmoothingFactor
  specAlpha = testStorage.maxAdjustmentFactor

func marketRecord(): EraParameters =
  ## The test record with four distinct market ratios and `G_max` = 1000.
  var record = testEraRecord()
  record.executionMarket = ExecutionMarketParameters(
    maxGasPerBlock: 1000,
    feeAdjustmentRate: Ratio(num: 1, den: 5),
    emaSmoothingFactor: Ratio(num: 3, den: 4))
  record.storageMarket = StorageMarketParameters(
    maxAdjustmentFactor: Ratio(num: 1, den: 4),
    emaSmoothingFactor: Ratio(num: 1, den: 3))
  record

func sentinelProof(): ProofOfLeadership =
  # All-default fields form the genesis sentinel, which bypasses leader-proof
  # verification — lets these tests drive the epoch pipeline without a VK.
  ProofOfLeadership()

proc mkState(
    utxos: openArray[Utxo], cfg = testLedgerConfig): LedgerState =
  LedgerState.fromUtxos(
    utxos, default(FieldElement), testSdpRegistry(), cfg).expect("seed")

proc mkFixtureTransferTx(input: Utxo): ValidSignedMantleTx =
  ## The exact tx shape the committed zksign fixture proof was generated for
  ## (input pk mkRealZkPubKey(1), value 100; one output of value 100).
  var stx = mkSignedTransferTx(
    [input.id], [Note(value: 100, zkPublicKey: default(ZkPublicKey))])
  stx.opProofs[0].transferProof = loadProof(zksignFixtureProof)
  mkValidTx(stx)

func mkInscribeTx(
    rng: ref HmacDrbgContext, channel: ChannelId
): ValidSignedMantleTx =
  ## A single ChannelInscribe op that JIT-creates `channel`; signed with a
  ## fresh Ed25519 key over the real tx hash so it verifies in `tryApplyTx`.
  let
    kp = mkEdKeyPair(rng)
    op = createChannelInscribeOp(ChannelInscribePayload(
      channelId: channel,
      inscription: @[byte 0x01],
      parent: default(Hash32),
      signer: kp.pubkey))
    body = MantleTx(ops: @[op])
    txHash = mantleTxHash(body).get
    stx = SignedMantleTx(
      tx: body,
      opProofs: @[OpProof(
        kind: opfChannelInscribe, ed25519SigProof: sign(kp.seckey, txHash))])
  mkValidTx(mkHashedSignedTx(stx, txHash))

suite "gas: per-operation execution gas":
  test "each op kind takes its own field of the gas profile":
    # Distinct values, so a swapped case arm fails.
    const profile = GasProfile(
      transfer: 101, channelConfig: 102, channelInscribe: 103,
      channelDeposit: 104, channelWithdraw: 105, channelTransfer: 106,
      sdpDeclare: 107, sdpWithdraw: 108, sdpActive: 109, leaderClaim: 110,
      claimPowReward: 111)
    for (opcode, expected) in [
        (OpTransfer, profile.transfer),
        (OpChannelConfig, profile.channelConfig),
        (OpChannelInscribe, profile.channelInscribe),
        (OpChannelDeposit, profile.channelDeposit),
        (OpChannelWithdraw, profile.channelWithdraw),
        (OpChannelTransfer, profile.channelTransfer),
        (OpSdpDeclare, profile.sdpDeclare),
        (OpSdpWithdraw, profile.sdpWithdraw),
        (OpSdpActive, profile.sdpActive),
        (OpLeaderClaim, profile.leaderClaim),
        (OpClaimPowReward, profile.claimPowReward)]:
      # A threshold of 1 keeps the scaled ops at their field value.
      check execution_gas(defaultOpForOpcode(opcode).get, 1, profile).get ==
        expected

  test "channel config/withdraw/transfer scale with the multisig threshold":
    for opcode in [OpChannelConfig, OpChannelWithdraw, OpChannelTransfer]:
      let op = defaultOpForOpcode(opcode).get
      check:
        execution_gas(op, 0, testGasProfile).get == Gas(0)
        execution_gas(op, 1, testGasProfile).get == Gas(59)
        execution_gas(op, 3, testGasProfile).get == Gas(177)
        execution_gas(op, uint16.high, testGasProfile).get == Gas(3_866_565)

  # Fails when the product wraps: 2^63 * 2 is 0 in `uint64`.
  test "execution_gas is none when the channel gas times the threshold wraps":
    var profile = testGasProfile
    profile.channelConfig = 1'u64 shl 63
    let op = defaultOpForOpcode(OpChannelConfig).get
    check:
      execution_gas(op, 1, profile).get == Gas(1'u64 shl 63)
      execution_gas(op, 2, profile).isNone

suite "gas: fee-market genesis state":
  test "FeeMarket.init opens both markets at price 1, counters at 0":
    let m = FeeMarket.init()
    check:
      m.executionBaseFee == GasPrice(1)
      m.storageGasPrice == GasPrice(1)
      m.averageExecutionGas == Gas(0)
      m.storageGasEma == Gas(0)
      m.storageGasConsumedInEpoch == Gas(0)
      m.gasPrices.executionBaseFee == GasPrice(1)
      m.gasPrices.storageGasPrice == GasPrice(1)

suite "gas: execution market update":
  test "sub-target block cannot push the base fee below 1":
    check:
      update_g_avg(0, 590, specQ) == Gas(59)
      update_base_fee(1, 59, specPhi, specTarget) == GasPrice(1)
    let m = FeeMarket(averageExecutionGas: 0, executionBaseFee: 1)
      .updateExecutionMarket(590, testExecution)
    check:
      m.averageExecutionGas == Gas(59)
      m.executionBaseFee == GasPrice(1)

  test "an idle run of blocks holds the base fee at its floor":
    # Upward rounding keeps the market alive: without it the first sub-target
    # block would floor the genesis fee to an absorbing 0.
    var m = FeeMarket.init()
    for _ in 0 ..< 100:
      m = m.updateExecutionMarket(0, testExecution)
    check:
      m.averageExecutionGas == Gas(0)
      m.executionBaseFee == GasPrice(1)

  test "sustained full blocks raise the base fee off its floor":
    var m = FeeMarket.init()
    for _ in 0 ..< 100:
      m = m.updateExecutionMarket(testExecution.maxGasPerBlock, testExecution)
    check m.executionBaseFee > GasPrice(1)

  test "at-target block holds the base fee near its previous value":
    check:
      update_g_avg(0, 3_193_460, specQ) == Gas(319_346)
      update_base_fee(1000, 319_346, specPhi, specTarget) == GasPrice(900)
    let m = FeeMarket(averageExecutionGas: 0, executionBaseFee: 1000)
      .updateExecutionMarket(3_193_460, testExecution)
    check:
      m.averageExecutionGas == Gas(319_346)
      m.executionBaseFee == GasPrice(900)

  test "zero base fee is absorbing":
    check update_base_fee(0, 12_345, specPhi, specTarget) == GasPrice(0)
    let m = FeeMarket(averageExecutionGas: 500, executionBaseFee: 0)
      .updateExecutionMarket(1000, testExecution)
    check m.executionBaseFee == GasPrice(0)

  # Fails when the step uses fixed ratios or a fixed `G_max`, or rounds the
  # fee down: the third step needs the round-up to give 104.
  test "updateExecutionMarket follows q, phi and G_max of the record":
    # q = 3/4, phi = 1/5, G_max = 1000, so G_target = 500.
    let p = marketRecord().executionMarket
    var m = FeeMarket(averageExecutionGas: 400, executionBaseFee: 100)
    # G_avg = (1*800 + 3*400) div 4 = 500.
    # fee = ceil(100 * (4*500 + 1*500) / (5*500)) = 100.
    m = m.updateExecutionMarket(800, p)
    check:
      m.averageExecutionGas == Gas(500)
      m.executionBaseFee == GasPrice(100)
    # G_avg = (1*1000 + 3*500) div 4 = 625. fee = ceil(100 * 2625 / 2500).
    m = m.updateExecutionMarket(1000, p)
    check:
      m.averageExecutionGas == Gas(625)
      m.executionBaseFee == GasPrice(105)
    # G_avg = 1875 div 4 = 468. fee = ceil(105 * 2468 / 2500) = ceil(103.656).
    m = m.updateExecutionMarket(0, p)
    check:
      m.averageExecutionGas == Gas(468)
      m.executionBaseFee == GasPrice(104)

suite "gas: storage market update":
  test "zero usage holds the price (hold guard)":
    check:
      update_usage(0, 0, specBeta) == Gas(0)
      update_storage_price(7, 0, 0, specAlpha) == GasPrice(7)

  test "high consumption clamps the price up":
    check:
      update_usage(1000, 0, specBeta) == Gas(500)
      update_storage_price(1000, 1000, 500, specAlpha) == GasPrice(1125)

  test "zero consumption clamps the price down":
    check:
      update_usage(0, 1000, specBeta) == Gas(500)
      update_storage_price(1000, 0, 500, specAlpha) == GasPrice(875)

  test "mid-range consumption tracks the ratio":
    check:
      update_usage(600, 500, specBeta) == Gas(550)
      # ceil(600000/550)
      update_storage_price(1000, 600, 550, specAlpha) == GasPrice(1091)

  test "the genesis price is a floor that heavy usage can still leave":
    check:
      update_storage_price(1, 0, 500, specAlpha) == GasPrice(1) # ceil(7/8), not 0
      update_storage_price(1, 1000, 500, specAlpha) == GasPrice(2) # ceil(9/8), not 1

  # Fails when the step uses fixed ratios, or when `update_usage` swaps the
  # weights of the latest usage and the previous usage.
  test "the storage step follows alpha and beta":
    let
      storage = marketRecord().storageMarket
      beta = storage.emaSmoothingFactor # 1/3, the weight of the latest usage
      alpha = storage.maxAdjustmentFactor # 1/4
    check:
      # (1*100 + 2*300) div 3.
      update_usage(100, 300, beta) == Gas(233)
      update_storage_price(101, 0, 0, alpha) == GasPrice(101)
      # 4*60 <= 3*100: ceil(101 * 3 / 4).
      update_storage_price(101, 60, 100, alpha) == GasPrice(76)
      # 4*130 >= 5*100: ceil(101 * 5 / 4).
      update_storage_price(101, 130, 100, alpha) == GasPrice(127)
      # ceil(101 * 110 / 100).
      update_storage_price(101, 110, 100, alpha) == GasPrice(112)

  test "updateStorageMarket consumes and resets the epoch counter":
    let m = FeeMarket(
      storageGasEma: 500, storageGasPrice: 1000, storageGasConsumedInEpoch: 600)
      .updateStorageMarket(testStorage)
    check:
      m.storageGasEma == Gas(550)
      m.storageGasPrice == GasPrice(1091)
      m.storageGasConsumedInEpoch == Gas(0)

  test "hold-guard sanity pair":
    # Zero effective target with nonzero prior usage still clamps down; zero
    # usage holds.
    let held = FeeMarket(
      storageGasEma: 0, storageGasPrice: 1000, storageGasConsumedInEpoch: 0)
      .updateStorageMarket(testStorage)
    check:
      held.storageGasEma == Gas(0)
      held.storageGasPrice == GasPrice(1000)
    let clamped = FeeMarket(
      storageGasEma: 800, storageGasPrice: 1000, storageGasConsumedInEpoch: 0)
      .updateStorageMarket(testStorage)
    check:
      clamped.storageGasEma == Gas(400)
      clamped.storageGasPrice == GasPrice(875)

suite "gas: tx execution gas and block limit":
  test "tryApplyTx sums per-op execution gas over the tx":
    # Two transfer ops would sum to 1180; driven here with Ed25519-signable
    # channel-inscribe ops, since transfers need a prover fixture.
    let transferOp = defaultOpForOpcode(OpTransfer).get
    check execution_gas(transferOp, 0, testGasProfile).get +
      execution_gas(transferOp, 0, testGasProfile).get == Gas(1180)

    let
      rng = HmacDrbgContext.new()
      kp1 = mkEdKeyPair(rng)
      kp2 = mkEdKeyPair(rng)
      op1 = createChannelInscribeOp(ChannelInscribePayload(
        channelId: mkChannelId(1), inscription: @[byte 0x01],
        parent: default(Hash32), signer: kp1.pubkey))
      op2 = createChannelInscribeOp(ChannelInscribePayload(
        channelId: mkChannelId(2), inscription: @[byte 0x02],
        parent: default(Hash32), signer: kp2.pubkey))
      body = MantleTx(ops: @[op1, op2])
      txHash = mantleTxHash(body).get
      tx = SignedMantleTx(
        tx: body,
        opProofs: @[
          OpProof(kind: opfChannelInscribe, ed25519SigProof: sign(kp1.seckey, txHash)),
          OpProof(kind: opfChannelInscribe, ed25519SigProof: sign(kp2.seckey, txHash)),
        ],
      )
    var s = mkState(@[])
    let
      vtx = mkValidTx(mkHashedSignedTx(tx, txHash))
      r = s.tryApplyTx(
        vtx, epoch = EpochNumber(0), slot = 0'u64, cfg = testLedgerConfig,
        verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
    check r.isOk
    let mf = s.mandatory_fees(vtx, testGasProfile)
    check:
      mf.isOk
      mf.get.executionGas == Gas(118)

  test "a JIT config then a 2-of-2 config on the same channel costs 118":
    let
      rng = HmacDrbgContext.new()
      kp1 = mkEdKeyPair(rng)
      kp2 = mkEdKeyPair(rng)
      cid = mkChannelId(0x43)
      createPayload = ChannelConfigPayload(
        channel: cid, keys: @[kp1.pubkey, kp2.pubkey],
        configurationThreshold: 2, transferThreshold: 1)
      create = createChannelConfigOp(createPayload)
      update = createChannelConfigOp(ChannelConfigPayload(
        channel: cid,
        parent: blake2b256Hash(encodeChannelConfig(createPayload).get),
        keys: @[kp1.pubkey],
        configurationThreshold: 1, transferThreshold: 1))
      body = MantleTx(ops: @[create, update])
      txHash = mantleTxHash(body).get
      tx = SignedMantleTx(
        tx: body,
        opProofs: @[
          OpProof(kind: opfChannelConfig, channelConfigOpProof: ChannelMultiSigProof()),
          OpProof(
            kind: opfChannelConfig,
            channelConfigOpProof: twoOfTwo(kp1, kp2, txHash)),
        ],
      )
      vtx = mkValidTx(mkHashedSignedTx(tx, txHash))
    var s = mkState(@[])
    let r = s.tryApplyTx(
      vtx, epoch = EpochNumber(0), slot = 0'u64, cfg = testLedgerConfig,
      verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
    check r.isOk
    # 0 for the JIT config, plus 2 × 59 for the 2-of-2 config.
    check txExecutionGas(vtx, testGasProfile).get == Gas(118)

  test "gas accumulator overflow":
    check:
      checkedAdd(uint64.high, 1'u64).isNone
      checkedMul(1000'u64, 1000'u64).isSome
      checkedMul(uint64.high, 2'u64).isNone

suite "gas: fee enforcement via committed transfer fixture":
  setup:
    check installZksignVk(zksignFixtureVk)

  test "balanced transfer accepted only when total gas cost is zero":
    let input = mkUtxoWithPk(mkRealZkPubKey(1), value = 100)
    var accept = mkState([input])
    accept.feeMarket.executionBaseFee = 0
    accept.feeMarket.storageGasPrice = 0
    check accept.tryApplyTxns(
      [mkFixtureTransferTx(input)], slot = 0'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq,
      verifyZk = verifyZkSig).isOk

    var reject = mkState([input])
    reject.feeMarket.executionBaseFee = 0
    reject.feeMarket.storageGasPrice = 1 # storage cost > zero surplus
    let r = reject.tryApplyTxns(
      [mkFixtureTransferTx(input)], slot = 0'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
    check r.error == InsufficientBalance

  test "prices come from ledger state, not the transaction":
    # The same tx is accepted at zeroed prices and rejected once the state's
    # execution base fee is raised — nothing the tx carries changed.
    let input = mkUtxoWithPk(mkRealZkPubKey(1), value = 100)
    var sOk = mkState([input])
    sOk.feeMarket.executionBaseFee = 0
    sOk.feeMarket.storageGasPrice = 0
    check sOk.tryApplyTxns(
      [mkFixtureTransferTx(input)], slot = 0'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq,
      verifyZk = verifyZkSig).isOk

    var sBad = mkState([input])
    sBad.feeMarket.executionBaseFee = 10
    sBad.feeMarket.storageGasPrice = 0
    let r = sBad.tryApplyTxns(
      [mkFixtureTransferTx(input)], slot = 0'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
    check r.error == InsufficientBalance

suite "gas: fee comparison width":
  test "surpluses at and past uint64 cover their fees":
    let
      one = 1'u64.to(Balance)
      u64Max = uint64.high.to(Balance)
    check:
      Balance.zero.covers(0'u64)
      not Balance.zero.covers(1'u64)
      u64Max.covers(uint64.high)
      not (u64Max - one).covers(uint64.high)
      (u64Max + one).covers(1'u64) # 2^64 wraps to 0 under a uint64 narrow
      not (Balance.zero - one).covers(0'u64)

suite "gas: storage accumulation and epoch rotation":
  test "block accumulates storage gas; rotation consumes and resets it":
    let rng = HmacDrbgContext.new()
    var s = mkState(@[])
    s.feeMarket.executionBaseFee = 0
    s.feeMarket.storageGasPrice = 0
    let
      tx = mkInscribeTx(rng, mkChannelId(1))
      encodedLen = Gas(tx.byteLen)
    s = s.tryApplyTxns(
      [tx], slot = 1'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq,
      verifyZk = verifyZkSig).expect("applied")
    check s.feeMarket.storageGasConsumedInEpoch == encodedLen

    s = s.tryApplyHeader(100, sentinelProof(), [], testLedgerConfig).expect("rotation")
    check:
      s.epochs.activeEpoch.epoch == 1
      s.feeMarket.storageGasConsumedInEpoch == Gas(0)
      s.feeMarket.storageGasEma == encodedLen div 2 # update_usage(len, 0)

  test "multi-epoch skip runs the storage update once per crossed epoch":
    var s = mkState(@[])
    s = s.tryApplyHeader(5, sentinelProof(), [], testLedgerConfig).expect("valid")
    s.feeMarket.storageGasEma = 800 # seed a nonzero EMA to observe halving
    s = s.tryApplyHeader(350, sentinelProof(), [], testLedgerConfig).expect("rotation")
    check:
      s.epochs.activeEpoch.epoch == 3
      s.feeMarket.storageGasEma == Gas(100) # 800 → 400 → 200 → 100
      s.feeMarket.storageGasConsumedInEpoch == Gas(0)

  test "mandatory_fees for ValidSignedMantleTx combines execution gas and storage gas":
    let
      rng = HmacDrbgContext.new()
      tx = mkInscribeTx(rng, mkChannelId(1))
    var s = mkState(@[])
    s.feeMarket.executionBaseFee = 2
    s.feeMarket.storageGasPrice = 3
    let
      mf = s.mandatory_fees(tx, testGasProfile).expect(
        "mandatory_fees should return fee breakdown (totalCost, executionGas, storageGas) for signed mantle tx"
      )
      expectedCost = (mf.executionGas * 2) + (mf.storageGas * 3)
    check mf.totalCost == expectedCost

  test "mandatory_fees prices a claim at 590 execution gas and its bytes":
    # 590 * 2 + 226 * 3. The 226 bytes are the op count (1), the opcode (1),
    # EpochNonce, BlockHash and PublicKey (3 * 32) and the ZkSignature (128).
    let tx = mkValidTx(SignedMantleTx(
      tx: MantleTx(ops: @[defaultOpForOpcode(OpClaimPowReward).get]),
      opProofs: @[defaultOpProofForOpcode(OpClaimPowReward).get]))
    var s = mkState(@[])
    s.feeMarket.executionBaseFee = 2
    s.feeMarket.storageGasPrice = 3
    check s.mandatory_fees(tx, testGasProfile).get.totalCost == GasCost(1_858)

  test "advanceEpochAndMarket rotates storage market and advances epoch without proof":
    var s = mkState(@[])
    s.feeMarket.storageGasEma = 800
    let advanced = s.advanceEpochAndMarket(350, testLedgerConfig).expect("advanced")
    check:
      advanced.epochs.activeEpoch.epoch == 3
      advanced.feeMarket.storageGasEma == Gas(100) # 800 → 400 → 200 → 100
      advanced.feeMarket.storageGasConsumedInEpoch == Gas(0)

suite "gas: era record wiring":
  # Fails when a block or an epoch step reads fixed ratios, or the ratios of
  # the other market: with `phi` and `alpha` swapped the price is 81.
  test "a block and an epoch follow the four market ratios of the record":
    let cfg = testLedgerConfigOf(marketRecord())
    var s = mkState(@[], cfg)
    s.feeMarket = FeeMarket(
      averageExecutionGas: 625, executionBaseFee: 105,
      storageGasEma: 300, storageGasPrice: 101, storageGasConsumedInEpoch: 100)
    # An empty block: the third step of the execution market test.
    s = s.tryApplyTxns(
      @[], slot = 1'u64, blockId = default(Hash32), cfg = cfg,
      verifyPoq = acceptAllPoq, verifyZk = verifyZkSig).expect("applied")
    check:
      s.feeMarket.averageExecutionGas == Gas(468)
      s.feeMarket.executionBaseFee == GasPrice(104)
    # Epoch 0 ends: usage (1*100 + 2*300) div 3 = 233. 4*100 <= 3*233, so
    # the price is ceil(101 * 3 / 4).
    s = s.advanceEpochAndMarket(100, cfg).expect("advanced")
    check:
      s.feeMarket.storageGasEma == Gas(233)
      s.feeMarket.storageGasPrice == GasPrice(76)

  # Fails when the block limit is a fixed value: 1180 is below 3,193,460.
  test "tryApplyTxns limits the block gas to G_max of the record":
    # Two transactions of 590 gas each, against G_max = 1000. A second
    # transfer has no proof fixture, so the transactions are inscriptions
    # at the transfer gas.
    var record = marketRecord()
    record.gasProfile.channelInscribe = 590
    let
      rng = HmacDrbgContext.new()
      cfg = testLedgerConfigOf(record)
      txs = [mkInscribeTx(rng, mkChannelId(1)), mkInscribeTx(rng, mkChannelId(2))]
    var s = mkState(@[], cfg)
    s.feeMarket.executionBaseFee = 0
    s.feeMarket.storageGasPrice = 0
    check:
      s.tryApplyTxns(
        txs.toOpenArray(0, 0), slot = 1'u64, blockId = default(Hash32),
        cfg = cfg, verifyPoq = acceptAllPoq, verifyZk = verifyZkSig).isOk
      s.tryApplyTxns(
        txs, slot = 1'u64, blockId = default(Hash32), cfg = cfg,
        verifyPoq = acceptAllPoq,
        verifyZk = verifyZkSig).error == TooMuchExecutionGas

{.pop.}
