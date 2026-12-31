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
  ../../logos_chain/utils/dynamic_merkle_tree,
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
      uDepIn = mkUtxo(value = 300, pkSeed = 5, opIdSeed = 5)
      voucher = block:
        var v: RewardVoucher
        v[0] = 1
        v
      leader = LeaderState.init().recordBlockLeader(voucher)
        .addPendingRewards(250).get.addEpochVouchers().get
    var state = testGenesisLedgerState()
    state.cryptarchiaLedger = state.cryptarchiaLedger.insertMintedUtxos(
      [uReady, uChan, uLocked, uDepIn])
    state.cryptarchiaLedger.leader = leader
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
      goodClaim = LeaderClaimPayload(
        rewardsRoot: root(leader.voucherTree), voucherNullifier: fe(2), publicKey: pk)
      claimNote = Utxo(
        opId: opId(goodClaim), outputIndex: 0,
        note: Note(value: 250, zkPublicKey: pk))
      step1 = TransferPayload(
        inputs: Inputs(noteIds: @[claimNote.id]),
        outputs: Outputs(notes: @[Note(value: 200, zkPublicKey: pk)]),
      )
      step1Out = Utxo(
        opId: opId(step1).get, outputIndex: 0,
        note: Note(value: 200, zkPublicKey: pk))
      step2 = TransferPayload(
        inputs: Inputs(noteIds: @[step1Out.id]),
        outputs: Outputs(notes: @[Note(value: 170, zkPublicKey: pk)]),
      )
      txChained = mkValidTx(unhashedTx([
        createLeaderClaimOp(goodClaim),
        createTransferOp(step1),
        createTransferOp(step2),
      ]))
      depOp = ChannelDepositPayload(
        channel: cid, inputs: Inputs(noteIds: @[uDepIn.id]), metadata: @[])
      nDeposited = Utxo(
        opId: opId(depOp).get, outputIndex: 0, note: uDepIn.note)
      ctOp = ChannelTransferPayload(
        channel: cid,
        inputs: Inputs(noteIds: @[nDeposited.id]),
        outputs: Outputs(notes: @[
          Note(value: 180, zkPublicKey: pk),
          Note(value: 120, zkPublicKey: mkZkPubKey(10)),
        ]),
      )
      ctOpId = opId(ctOp).get
      nWithdrawn = Utxo(
        opId: ctOpId, outputIndex: 0, note: Note(value: 180, zkPublicKey: pk))
      nKept = Utxo(
        opId: ctOpId, outputIndex: 1, note: Note(value: 120, zkPublicKey: mkZkPubKey(10)))
      settleMtx = MantleTx(ops: @[
        createChannelDepositOp(depOp),
        createChannelTransferOp(ctOp),
        createChannelWithdrawOp(ChannelWithdrawPayload(
          channel: cid, inputs: Inputs(noteIds: @[nWithdrawn.id]))),
        createTransferOp(TransferPayload(
          inputs: Inputs(noteIds: @[nWithdrawn.id]),
          outputs: Outputs(notes: @[Note(value: 130, zkPublicKey: pk)]))),
      ])
      settleHash = mantleTxHash(settleMtx).get
      settleSig = ChannelMultiSigProof(
        signatures: @[sign(testTxKeyPair.seckey, settleHash)],
        indexes: @[ChannelKeyIndex(0)],
      )
      txSettle = mkValidTx(mkHashedSignedTx(
        SignedMantleTx(
          tx: settleMtx,
          opProofs: @[
            OpProof(kind: opfChannelDeposit, channelDepositProof: default(ZkSigProof)),
            OpProof(kind: opfChannelTransfer, channelTransferOpProof: settleSig),
            OpProof(kind: opfChannelWithdraw, channelWithdrawOpProof: settleSig),
            OpProof(kind: opfTransfer, transferProof: default(ZkSigProof)),
          ]),
        settleHash))
      feeSpend = createTransferOp(TransferPayload(
        inputs: Inputs(noteIds: @[uReady.id]),
        outputs: Outputs(notes: @[Note(value: 150, zkPublicKey: pk)])))
      txWithdrawNonChan = mkValidTx(unhashedTx([
        createChannelWithdrawOp(ChannelWithdrawPayload(
          channel: cid, inputs: Inputs(noteIds: @[uReady.id, uMissing.id]))),
        feeSpend,
      ]))
      txWithdrawLocked = mkValidTx(unhashedTx([
        createChannelWithdrawOp(ChannelWithdrawPayload(
          channel: cid, inputs: Inputs(noteIds: @[uLocked.id]))),
        feeSpend,
      ]))
      txWithdrawMissing = mkValidTx(unhashedTx([
        createChannelWithdrawOp(ChannelWithdrawPayload(
          channel: cid, inputs: Inputs(noteIds: @[uMissing.id]))),
        feeSpend,
      ]))
      txUnbalancedCt = mkValidTx(unhashedTx([
        createChannelTransferOp(ChannelTransferPayload(
          channel: cid,
          inputs: Inputs(noteIds: @[uChan.id]),
          outputs: Outputs(notes: @[Note(value: 250, zkPublicKey: pk)]))),
        feeSpend,
      ]))
    var builder = initBlockTxBuilder(state, testLedgerConfig, SlotNumber(1))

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
      builder.previewTip(txChained, totalCost = 25).kind == TxPreviewKind.Ready
      builder.previewTip(txChained, totalCost = 25).tip == 55'u64
      builder.previewTip(txSettle, totalCost = 15).kind == TxPreviewKind.Ready
      builder.previewTip(txSettle, totalCost = 15).tip == 35'u64
      builder.previewTip(txWithdrawNonChan, totalCost = 0).kind == TxPreviewKind.Unpayable
      builder.previewTip(txWithdrawLocked, totalCost = 0).kind == TxPreviewKind.Unpayable
      builder.previewTip(txWithdrawMissing, totalCost = 0).kind == TxPreviewKind.MissingNote
      builder.previewTip(txWithdrawMissing, totalCost = 0).missingNote == uMissing.id
      builder.previewTip(txUnbalancedCt, totalCost = 0).kind == TxPreviewKind.Unpayable
    let settleUnlocked = builder.tryInclude(
      txSettle, execGas = 100, storageGas = 50, totalCost = 15,
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig).get
    check:
      nDeposited.id in settleUnlocked
      nKept.id in settleUnlocked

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
      builder.totals.executionGas == 100'u64
      builder.totals.feeCollected == 20'u64
      builder.totals.feeTip == 30'u64
      builder.state.feeMarket.storageGasConsumedInEpoch == 50'u64
      u1.id notin builder.state.cryptarchiaLedger.latestUtxos
      okOuts[0] in builder.state.cryptarchiaLedger.latestUtxos

    let failRes = builder.tryInclude(
      txOverGas,
      execGas = testEraRecord().executionMarket.maxGasPerBlock,
      storageGas = 10,
      totalCost = 0,
      verifyPoq = acceptAllPoq,
      verifyZk = acceptAllZkSig,
    )
    check:
      failRes.error == LedgerError.TooMuchExecutionGas
      # Rollback preserved previous accumulators and state.
      builder.totals.executionGas == 100'u64
      builder.totals.feeCollected == 20'u64
      builder.totals.feeTip == 30'u64
      u2.id in builder.state.cryptarchiaLedger.latestUtxos

  test "previewTip handles ClaimPowReward intra-tx spend and rejects replayed claims":
    let pk = mkZkPubKey(9)
    var
      state = testGenesisLedgerState()
      anchor: Hash32
    for seed in 1'u8 .. 255'u8:
      let candidate = mkId(seed)
      if puzzleTicket(ClaimPowRewardPayload(
          epochNonce: default(FieldElement), blockHash: candidate, publicKey: pk
        )).satisfies(state.pow.difficultyReward):
        anchor = candidate
        break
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
      extraOp = createChannelInscribeOp(ChannelInscribePayload(
        channelId: mkChannelId(7),
        inscription: @[byte 1],
        parent: default(Hash32),
        signer: testTxKeyPair.pubkey,
      ))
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
      replaySpentTx = mkValidTx(SignedMantleTx(
        tx: MantleTx(ops: @[
          createClaimPowRewardOp(claim), createTransferOp(spendOp), extraOp]),
        opProofs: @[
          OpProof(kind: opfClaimPowReward, claimPowRewardProof: default(ZkSigProof)),
          OpProof(kind: opfTransfer, transferProof: default(ZkSigProof)),
          OpProof(kind: opfChannelInscribe, ed25519SigProof: default(Ed25519Signature)),
        ]))
    var builder = initBlockTxBuilder(state, testLedgerConfig, SlotNumber(2))
    check:
      builder.previewTip(intraTx, totalCost = 10).kind == TxPreviewKind.Ready
      builder.previewTip(intraTx, totalCost = 10).tip == 40'u64
      builder.previewTip(dupTx, totalCost = 0).kind == TxPreviewKind.Unpayable
      # Apply [ClaimPowReward -> M, Transfer(M -> X)] through tryInclude under
      # acceptAllZkSig: M is now spent (absent from latestUtxos) while X remains.
      builder.tryInclude(
        intraTx, execGas = 100, storageGas = 50, totalCost = 10,
        verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig).isOk
      minted.id notin builder.state.cryptarchiaLedger.latestUtxos

    let
      alreadyClaimed = builder.state
      replayBuilder = initBlockTxBuilder(
        alreadyClaimed, testLedgerConfig, SlotNumber(3))
    check:
      replayBuilder.previewTip(claimOnlyTx, totalCost = 0).kind ==
        TxPreviewKind.Unpayable
      replayBuilder.previewTip(replaySpentTx, totalCost = 0).kind ==
        TxPreviewKind.Unpayable

    # Past the PoW window (after closeBlock prunes nullifiers), PowBlockOutsideWindow
    # still rejects the replay before Transfer can re-insert X.
    const expiredSlot = SlotNumber(2 + testLedgerConfig.pow.window)
    var expired = alreadyClaimed
    expired.pow = expired.pow.closeBlock(
      mkId(0xfe), expiredSlot, testLedgerConfig.pow)
    check expired.pow.nullifiers.len == 0
    let expiredBuilder = initBlockTxBuilder(
      expired, testLedgerConfig, expiredSlot + 1)
    check expiredBuilder.previewTip(replaySpentTx, totalCost = 0).kind ==
      TxPreviewKind.Unpayable

{.pop.}
