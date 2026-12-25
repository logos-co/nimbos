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
  unittest2,
  bearssl/rand,
  libp2p/crypto/ed25519/ed25519,
  ../../logos_chain/ledger/[cryptarchia_state, mantle_state],
  ../../logos_chain/core/mantle/[operations, proofs, tx_hashing],
  ../core/mantle/test_helpers

from ./test_helpers import seedChannelNotes, seedMantle, twoOfTwo

suite "MantleState.tryApplyChannelTransfer":
  test "happy path: inputs consumed, outputs registered under the transfer OpId":
    let
      rng = HmacDrbgContext.new()
      kp1 = mkEdKeyPair(rng)
      kp2 = mkEdKeyPair(rng)
      cid = mkChannelId(1)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [kp1.pubkey, kp2.pubkey], [note])
      cs = CryptarchiaState.init([note])
      txHash = mkTxHash()
      out0 = mkNote(60, pkSeed = 5)
      out1 = mkNote(40, pkSeed = 6)
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[out0, out1]))
      r = m.tryApplyChannelTransfer(
        cs, ServiceNotes.init(), op, twoOfTwo(kp1, kp2, txHash), txHash)
    check r.isOk
    let
      (newMs, newCs) = r.get
      expected0 = Utxo(opId: opId(op).get, outputIndex: 0, note: out0)
      expected1 = Utxo(opId: opId(op).get, outputIndex: 1, note: out1)
    check:
      newCs.len == 2
      not newCs.utxos.contains(note.id)
      newCs.utxos.get(expected0.id) == Opt.some(expected0)
      newCs.utxos.get(expected1.id) == Opt.some(expected1)
      not newMs.channelNotes.isChannelNote(note.id)
      newMs.channelNotes.isChannelNoteOf(expected0.id, cid)
      newMs.channelNotes.isChannelNoteOf(expected1.id, cid)

  test "outputs worth more than the inputs → UnbalancedTransfer":
    let
      cid = mkChannelId(2)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [], [note])
      cs = CryptarchiaState.init([note])
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(101, pkSeed = 5)]))
      r = m.tryApplyChannelTransfer(
        cs, ServiceNotes.init(), op, ChannelMultiSigProof(), mkTxHash())
    check r.error == UnbalancedTransfer

  test "outputs worth less than the inputs → UnbalancedTransfer":
    let
      cid = mkChannelId(3)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [], [note])
      cs = CryptarchiaState.init([note])
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(99, pkSeed = 5)]))
      r = m.tryApplyChannelTransfer(
        cs, ServiceNotes.init(), op, ChannelMultiSigProof(), mkTxHash())
    check r.error == UnbalancedTransfer

  test "output sum past uint64 → BalanceOutOfRange":
    let
      cid = mkChannelId(5)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [], [note])
      cs = CryptarchiaState.init([note])
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]),
        outputs: Outputs(notes: @[mkNote(uint64.high, pkSeed = 5), mkNote(2, pkSeed = 6)]))
      r = m.tryApplyChannelTransfer(
        cs, ServiceNotes.init(), op, ChannelMultiSigProof(), mkTxHash())
    check r.error == BalanceOutOfRange

  test "channel doesn't exist → ChannelNotFound":
    let
      cid = mkChannelId(6)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [], [note])
      cs = CryptarchiaState.init([note])
      op = ChannelTransferPayload(
        channel: mkChannelId(0xFF), inputs: Inputs(noteIds: @[note.id]),
        outputs: Outputs(notes: @[mkNote(100, pkSeed = 5)]))
      r = m.tryApplyChannelTransfer(
        cs, ServiceNotes.init(), op, ChannelMultiSigProof(), mkTxHash())
    check r.error == ChannelNotFound

  test "input that is not a channel note → NotAChannelNote":
    let
      cid = mkChannelId(7)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [])
      cs = CryptarchiaState.init([note])
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(100, pkSeed = 5)]))
      r = m.tryApplyChannelTransfer(
        cs, ServiceNotes.init(), op, ChannelMultiSigProof(), mkTxHash())
    check r.error == NotAChannelNote

  test "input owned by another channel → NotAChannelNote":
    let
      cid = mkChannelId(8)
      note = mkUtxo(value = 100, pkSeed = 1)
      cs = CryptarchiaState.init([note])
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(100, pkSeed = 5)]))
    var m = seedMantle(cid, [])
    m.channelNotes = seedChannelNotes([(note: note, channel: mkChannelId(0xB0))])
    let r = m.tryApplyChannelTransfer(
      cs, ServiceNotes.init(), op, ChannelMultiSigProof(), mkTxHash())
    check r.error == NotAChannelNote

  test "input missing from the UTXO set → InvalidNote":
    let
      cid = mkChannelId(10)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [], [note])
      cs = CryptarchiaState.init()
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(100, pkSeed = 5)]))
      r = m.tryApplyChannelTransfer(
        cs, ServiceNotes.init(), op, ChannelMultiSigProof(), mkTxHash())
    check r.error == InvalidNote

  test "service note input → ServiceNote":
    let
      cid = mkChannelId(11)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [], [note])
      cs = CryptarchiaState.init([note])
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(100, pkSeed = 5)]))
      serviceNotes = ServiceNotes.init().insert(note.id, initHashSet[DeclarationId]())
      r = m.tryApplyChannelTransfer(
        cs, serviceNotes, op, ChannelMultiSigProof(), mkTxHash())
    check r.error == ServiceNote

  test "signature count != transferThreshold → ThresholdUnmet":
    let
      rng = HmacDrbgContext.new()
      kp1 = mkEdKeyPair(rng)
      kp2 = mkEdKeyPair(rng)
      cid = mkChannelId(12)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [kp1.pubkey, kp2.pubkey], [note])
      cs = CryptarchiaState.init([note])
      txHash = mkTxHash()
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(100, pkSeed = 5)]))
      proof = ChannelMultiSigProof(
        signatures: @[sign(kp1.seckey, txHash)],
        indexes: @[ChannelKeyIndex(0)],
      )
      r = m.tryApplyChannelTransfer(cs, ServiceNotes.init(), op, proof, txHash)
    check r.error == ThresholdUnmet

  test "OOB sig index → InvalidTxProof":
    let
      rng = HmacDrbgContext.new()
      kp1 = mkEdKeyPair(rng)
      kp2 = mkEdKeyPair(rng)
      cid = mkChannelId(13)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [kp1.pubkey, kp2.pubkey], [note])
      cs = CryptarchiaState.init([note])
      txHash = mkTxHash()
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(100, pkSeed = 5)]))
      proof = ChannelMultiSigProof(
        signatures: @[sign(kp1.seckey, txHash), sign(kp2.seckey, txHash)],
        indexes: @[ChannelKeyIndex(0), ChannelKeyIndex(99)],
      )
      r = m.tryApplyChannelTransfer(cs, ServiceNotes.init(), op, proof, txHash)
    check r.error == InvalidTxProof

  test "tampered signature → InvalidTxProof":
    let
      rng = HmacDrbgContext.new()
      kp1 = mkEdKeyPair(rng)
      kp2 = mkEdKeyPair(rng)
      cid = mkChannelId(14)
      note = mkUtxo(value = 100, pkSeed = 1)
      m = seedMantle(cid, [kp1.pubkey, kp2.pubkey], [note])
      cs = CryptarchiaState.init([note])
      txHash = mkTxHash()
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(100, pkSeed = 5)]))
      proof = ChannelMultiSigProof(
        signatures: @[
          sign(kp1.seckey, mkTxHash(seed = 0xEE)),
          sign(kp2.seckey, txHash),
        ],
        indexes: @[ChannelKeyIndex(0), ChannelKeyIndex(1)],
      )
      r = m.tryApplyChannelTransfer(cs, ServiceNotes.init(), op, proof, txHash)
    check r.error == InvalidTxProof

  test "preserves LeaderState":
    let
      rng = HmacDrbgContext.new()
      kp1 = mkEdKeyPair(rng)
      kp2 = mkEdKeyPair(rng)
      cid = mkChannelId(15)
      note = mkUtxo(value = 100, pkSeed = 1)
      leader = LeaderState.init().recordBlockLeader(default(RewardVoucher)).addPendingRewards(42).get
        .addEpochVouchers().get
      cs = CryptarchiaState(
        utxos: UtxoStore.init().insert(note.id, note).store, leader: leader)
      m = seedMantle(cid, [kp1.pubkey, kp2.pubkey], [note])
      txHash = mkTxHash()
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[mkNote(100, pkSeed = 5)]))
      r = m.tryApplyChannelTransfer(
        cs, ServiceNotes.init(), op, twoOfTwo(kp1, kp2, txHash), txHash)
    check:
      r.isOk
      r.get.cs.leader == leader

suite "channel notes lifecycle":
  test "deposit → transfer → withdraw → regular Transfer spends the release":
    # Drives the pure transition cores: a real deposit needs a ZkSignature
    # fixture, which the verify wrapper's own suite covers.
    let
      cid = mkChannelId(30)
      deposited = mkUtxo(value = 100, pkSeed = 1)
      depositOp = ChannelDepositPayload(
        channel: cid, inputs: Inputs(noteIds: @[deposited.id]), metadata: @[])
      afterDeposit = applyChannelDeposit(
        ChannelNotes.init(), CryptarchiaState.init([deposited]), depositOp
      ).expect("deposit applies")
      channelNote = Utxo(
        opId: opId(depositOp).get, outputIndex: 0, note: deposited.note)
    check:
      afterDeposit.channelNotes.isChannelNoteOf(channelNote.id, cid)
      not afterDeposit.cs.utxos.contains(deposited.id)

    # Reassign the value to a sequencer-controlled key.
    let
      reassigned = mkNote(100, pkSeed = 7)
      transferOp = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[channelNote.id]), outputs: Outputs(notes: @[reassigned]))
      afterTransfer = applyChannelTransfer(
        afterDeposit.channelNotes, afterDeposit.cs, transferOp
      ).expect("transfer applies")
      transferred = Utxo(
        opId: opId(transferOp).get, outputIndex: 0, note: reassigned)
    check:
      afterTransfer.channelNotes.isChannelNoteOf(transferred.id, cid)
      not afterTransfer.channelNotes.isChannelNote(channelNote.id)

    # Release it, then spend it as an ordinary note.
    let
      withdrawOp = ChannelWithdrawPayload(
        channel: cid, inputs: Inputs(noteIds: @[transferred.id]))
      afterWithdraw = applyChannelWithdraw(
        afterTransfer.channelNotes, withdrawOp).expect("withdraw applies")
      spend = TransferPayload(
        inputs: Inputs(noteIds: @[transferred.id]),
        outputs: Outputs(notes: @[mkNote(100, pkSeed = 8)]),
      )
    check:
      afterWithdraw.isEmpty
      afterTransfer.cs.applyTransferState(
        ServiceNotes.init(), afterWithdraw, spend).isOk

{.pop.}
