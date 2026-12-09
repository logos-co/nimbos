# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/sets,
  results,
  unittest2,
  libp2p/crypto/ed25519/ed25519,
  ../../logos_chain/core/mantle/[operations, primitives, proofs, tx_hashing, tx_types, utxo],
  ../../logos_chain/ledger/[block_builder, ledger],
  ../core/mantle/test_helpers,
  ./sdp/test_helpers,
  ./test_helpers,
  ../testutil

suite "ledger/block_builder":
  test "previewTip classifies ready, shortfall, missing, locked, invalid claim, and intra-tx withdraw":
    var cid: ChannelId
    cid[0] = 42
    let
      pk = mkZkPubKey(9)
      uReady = mkUtxo(value = 200, pkSeed = 1, opIdSeed = 1)
      uChan = mkUtxo(value = 300, pkSeed = 2, opIdSeed = 2)
      uLocked = mkUtxo(value = 400, pkSeed = 3, opIdSeed = 3)
      uMissing = mkUtxo(value = 100, pkSeed = 4, opIdSeed = 4)
    var state = testGenesisLedgerState()
    state.cryptarchiaLedger = state.cryptarchiaLedger.insertMintedUtxos(
      [uReady, uChan, uLocked])
    state.mantleLedger = seedMantle(
      cid, [testTxKeyPair.pubkey], owned = [uChan], transferThreshold = 1)
    state.sdp.state.serviceNotes = state.sdp.state.serviceNotes.insert(
      uLocked.id, default(HashSet[DeclarationId]))

    let
      (txReady, _) = mkTrivialSignedTransfer(
        [uReady.id], [Note(value: 150, zkPublicKey: pk)])
      (txMissing, _) = mkTrivialSignedTransfer(
        [uMissing.id], [Note(value: 50, zkPublicKey: pk)])
      (txChannelHeld, _) = mkTrivialSignedTransfer(
        [uChan.id], [Note(value: 100, zkPublicKey: pk)])
      (txLocked, _) = mkTrivialSignedTransfer(
        [uLocked.id], [Note(value: 100, zkPublicKey: pk)])
      badClaim = LeaderClaimPayload(
        rewardsRoot: default(FieldElement), voucherNullifier: fe(1), publicKey: pk)
      txBadClaim = mkValidTx(SignedMantleTx(
        tx: MantleTx(ops: @[createLeaderClaimOp(badClaim)]),
        opProofs: @[OpProof(
          kind: opfLeaderClaim, proofOfClaimProof: default(ProofOfClaimProof))]))
      withdrawOp = ChannelWithdrawPayload(
        channel: cid, inputs: Inputs(noteIds: @[uChan.id]))
      spendChanOp = TransferPayload(
        inputs: Inputs(noteIds: @[uChan.id]),
        outputs: Outputs(notes: @[Note(value: 200, zkPublicKey: pk)]),
      )
      intraMtx = MantleTx(ops: @[
        createChannelWithdrawOp(withdrawOp),
        createTransferOp(spendChanOp),
      ])
      intraHash = mantleTxHash(intraMtx).get
      txIntraWithdraw = mkValidTx(mkHashedSignedTx(
        SignedMantleTx(
          tx: intraMtx,
          opProofs: @[
            OpProof(
              kind: opfChannelWithdraw,
              channelWithdrawOpProof: ChannelMultiSigProof(
                signatures: @[sign(testTxKeyPair.seckey, intraHash)],
                indexes: @[ChannelKeyIndex(0)],
              )),
            OpProof(kind: opfTransfer, transferProof: default(ZkSigProof)),
          ]),
        intraHash))
      builder = initBlockTxBuilder(state, testLedgerConfig, SlotNumber(1))

    check:
      builder.previewTip(txReady, totalCost = 30).kind == TxPreviewKind.Ready
      builder.previewTip(txReady, totalCost = 30).tip == 20'u64
      builder.previewTip(txReady, totalCost = 51).kind == TxPreviewKind.Unpayable
      builder.previewTip(txMissing, totalCost = 0).kind == TxPreviewKind.MissingNote
      builder.previewTip(txMissing, totalCost = 0).missingNote == uMissing.id
      builder.previewTip(txChannelHeld, totalCost = 0).kind == TxPreviewKind.MissingNote
      builder.previewTip(txChannelHeld, totalCost = 0).missingNote == uChan.id
      builder.previewTip(txLocked, totalCost = 0).kind == TxPreviewKind.Unpayable
      builder.previewTip(txBadClaim, totalCost = 0).kind == TxPreviewKind.Unpayable
      builder.previewTip(txIntraWithdraw, totalCost = 40).kind == TxPreviewKind.Ready
      builder.previewTip(txIntraWithdraw, totalCost = 40).tip == 60'u64

  test "tryInclude commits accumulators and returns unlocked notes, or rolls back on error":
    let
      pk = mkZkPubKey(9)
      u1 = mkUtxo(value = 200, pkSeed = 1, opIdSeed = 11)
      u2 = mkUtxo(value = 500, pkSeed = 2, opIdSeed = 12)
    var state = testGenesisLedgerState()
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0
    state.cryptarchiaLedger = state.cryptarchiaLedger.insertMintedUtxos([u1, u2])

    let
      (txOk, okOuts) = mkTrivialSignedTransfer(
        [u1.id], [Note(value: 150, zkPublicKey: pk)])
      (txOverGas, _) = mkTrivialSignedTransfer(
        [u2.id], [Note(value: 100, zkPublicKey: pk)])

    var builder = initBlockTxBuilder(state, testLedgerConfig, SlotNumber(1))
    let unlocked = builder.tryInclude(
      txOk, execGas = 100, storageGas = 50, totalCost = 20,
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig,
    ).get
    check:
      unlocked == okOuts
      builder.blockExecutionGas == 100'u64
      builder.totalFeeCollected == 20'u64
      builder.totalFeeTip == 30'u64
      builder.state.feeMarket.storageGasConsumedInEpoch == 50'u64
      u1.id notin builder.state.cryptarchiaLedger.latestUtxos
      okOuts[0] in builder.state.cryptarchiaLedger.latestUtxos

    let failRes = builder.tryInclude(
      txOverGas,
      execGas = MAX_EXECUTION_GAS_PER_BLOCK,
      storageGas = 10,
      totalCost = 0,
      verifyPoq = acceptAllPoq,
      verifyZk = acceptAllZkSig,
    )
    check:
      failRes.isErr
      failRes.error == LedgerError.TooMuchExecutionGas
      # Rollback preserved previous accumulators and state.
      builder.blockExecutionGas == 100'u64
      builder.totalFeeCollected == 20'u64
      builder.totalFeeTip == 30'u64
      u2.id in builder.state.cryptarchiaLedger.latestUtxos

  test "previewTip handles ClaimPowReward intra-tx spend and rejects duplicate minted notes":
    let
      pk = mkZkPubKey(9)
      anchor = mkId(0x55)
    var state = testGenesisLedgerState()
    state.pow = state.pow.closeBlock(anchor, SlotNumber(1), testLedgerConfig.pow)
    let reward = state.pow.epochReward
    check reward > 0'u64

    let
      claim = ClaimPowRewardPayload(
        epochNonce: default(FieldElement), blockHash: anchor, publicKey: pk)
      minted = Utxo(
        opId: opId(claim), outputIndex: 0,
        note: Note(value: reward, zkPublicKey: pk))
      spendOp = TransferPayload(
        inputs: Inputs(noteIds: @[minted.id]),
        outputs: Outputs(notes: @[Note(value: reward - 50, zkPublicKey: pk)]),
      )
      intraTx = mkValidTx(SignedMantleTx(
        tx: MantleTx(ops: @[createClaimPowRewardOp(claim), createTransferOp(spendOp)]),
        opProofs: @[
          OpProof(kind: opfClaimPowReward, claimPowRewardProof: default(ZkSigProof)),
          OpProof(kind: opfTransfer, transferProof: default(ZkSigProof)),
        ]))
      dupTx = mkValidTx(SignedMantleTx(
        tx: MantleTx(ops: @[
          createClaimPowRewardOp(claim), createClaimPowRewardOp(claim)]),
        opProofs: @[
          OpProof(kind: opfClaimPowReward, claimPowRewardProof: default(ZkSigProof)),
          OpProof(kind: opfClaimPowReward, claimPowRewardProof: default(ZkSigProof)),
        ]))
      claimOnlyTx = mkValidTx(SignedMantleTx(
        tx: MantleTx(ops: @[createClaimPowRewardOp(claim)]),
        opProofs: @[
          OpProof(kind: opfClaimPowReward, claimPowRewardProof: default(ZkSigProof)),
        ]))
      builder = initBlockTxBuilder(state, testLedgerConfig, SlotNumber(2))
    check:
      builder.previewTip(intraTx, totalCost = 10).kind == TxPreviewKind.Ready
      builder.previewTip(intraTx, totalCost = 10).tip == 40'u64
      builder.previewTip(dupTx, totalCost = 0).kind == TxPreviewKind.Unpayable

    var alreadyClaimed = state
    alreadyClaimed.cryptarchiaLedger =
      alreadyClaimed.cryptarchiaLedger.insertMintedUtxos([minted])
    let replayBuilder = initBlockTxBuilder(alreadyClaimed, testLedgerConfig, SlotNumber(2))
    check replayBuilder.previewTip(claimOnlyTx, totalCost = 0).kind ==
      TxPreviewKind.Unpayable

{.pop.}
