# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[os, strutils],
  unittest2,
  results,
  stew/io2,
  bearssl/rand,
  libp2p/crypto/ed25519/ed25519,
  ../../logos_chain/ledger/[
    balance, cryptarchia_state, ledger, types],
  ../../logos_chain/ledger/sdp/[ops, registry, rewards, state],
  ../../logos_chain/core/mantle/[
    primitives, operations, proofs, tx_hashing, tx_types, utxo],
  ../../logos_chain/core/types,
  ../../logos_chain/zk/pol,
  ../zk/zksign_helpers,
  ./sdp/test_helpers,
  ../core/mantle/test_helpers,
  ../testutil

func initLedger(
    id: TestId,
    state: LedgerState,
    config: LedgerConfig = LedgerConfig(),
    leaderProofVerifier: LeaderProofVerifier = mockVerifyLeaderProof,
): Ledger[TestId] =
  Ledger[TestId].init(id, state, config, leaderProofVerifier)

proc prepareUpdateWithHeader[Id](
    l: Ledger[Id],
    parentId: Id,
    slot: SlotNumber,
    proof: ProofOfLeadership,
    txs: openArray[ValidSignedMantleTx],
): Result[LedgerState, LedgerError] =
  let parent = l.state(parentId).valueOr:
    return err(ParentNotFound)
  let afterHeader =
    ?parent.tryApplyHeader(slot, proof, [], l.config, l.leaderProofVerifier)
  l.prepareUpdate(slot, default(Hash32), afterHeader, txs)

from ./test_helpers import acceptAllZkSig, testLedgerConfig

const
  testsDir = currentSourcePath.rsplit({os.DirSep, os.AltSep}, 1)[0]
  fixtureVk = testsDir / "../fixtures/pol/verification_key.json"

proc mkProvider(seed: byte): ProviderId =
  var bytes: array[EdPublicKeySize, byte]
  bytes[0] = seed
  ProviderId(data: bytes)

proc mkState(utxos: openArray[Utxo]): LedgerState =
  ## Epoch-seeded genesis-style state under `testLedgerConfig` (zero nonce);
  ## the bare, un-seeded constructor no longer exists.
  LedgerState.fromUtxos(
    utxos, default(FieldElement), testSdpRegistry(), testLedgerConfig
  ).expect("seed")

proc mkFixtureTransferTx(input: Utxo): ValidSignedMantleTx =
  ## The exact tx shape the committed zksign fixture proof was generated for.
  var stx = mkSignedTransferTx(
    [input.id], [Note(value: 100, zkPublicKey: default(ZkPublicKey))])
  stx.opProofs[0].transferProof = loadProof(zksignFixtureProof)
  mkValidTx(stx)

suite "LedgerState constructors and reads":
  test "fromUtxos with empty seq → empty state":
    let s = mkState(@[])
    check s.latestUtxos.len == 0

  test "fromUtxos with N utxos → state populated":
    let
      u1 = mkUtxo(value = 50, pkSeed = 1)
      u2 = mkUtxo(value = 100, pkSeed = 2)
      s = mkState([u1, u2])
    check s.latestUtxos.len == 2
    check s.latestUtxos.contains(u1.id)
    check s.latestUtxos.contains(u2.id)

suite "tryApplyHeader":
  test "genesis-sentinel proof returns state unchanged":
    let
      u = mkUtxo()
      s0 = mkState([u])
      r = s0.tryApplyHeader(
        slot = 1'u64, proof = mkProof(), uncleSlots = [], cfg = testLedgerConfig)
    check r.isOk
    check r.get.latestUtxos == s0.latestUtxos

  test "returns VerifierNotInitialised when VK singleton missing":
    pol.resetVkForTesting()
    let s0 = mkState([mkUtxo()])
    var bad = mkProof()
    bad.proof[0] = 0x01  # break the genesis sentinel so verify is invoked
    let r = s0.tryApplyHeader(
      slot = 1'u64, proof = bad, uncleSlots = [], cfg = testLedgerConfig)
    check r.error == VerifierNotInitialised

  test "returns InvalidProofOfLeadership when verifier rejects":
    pol.resetVkForTesting()
    let vkText = readAllChars(fixtureVk).valueOr:
      check false
      return
    let vk = parseVk(vkText).valueOr:
      check false
      return
    check pol.initVk(vk).isOk

    let s0 = mkState([mkUtxo()])
    var bad = mkProof()
    bad.proof[0] = 0x01  # bit-pattern can't be a valid compressed G1 point
    let r = s0.tryApplyHeader(
      slot = 1'u64, proof = bad, uncleSlots = [], cfg = testLedgerConfig)
    check r.error == InvalidProofOfLeadership

suite "tryApplyTx — channel ops":
  proc mkChannelState(
      utxos: openArray[Utxo],
      cid: ChannelId,
      key: Ed25519PublicKey,
      owned: openArray[Utxo],
  ): LedgerState =
    ## Ledger seeded with a 1-of-1 channel that already owns `owned`.
    var s = mkState(utxos)
    s.mantleLedger = MantleState.init().tryApplyChannelConfig(
      ChannelConfigPayload(
        channel: cid,
        keys: @[key],
        configurationThreshold: 1,
        transferThreshold: 1,
      ),
      # A just-in-time created channel has no accredited keys to check the
      # proof against, so the tx hash is immaterial here.
      ChannelMultiSigProof(), default(Hash32), blockSlot = 0'u64,
    ).expect("valid config")
    for u in owned:
      s.mantleLedger.channelNotes =
        s.mantleLedger.channelNotes.registerChannelNote(u.id, cid)
          .expect("fresh note")
    s

  test "ChannelWithdraw contributes nothing to the transaction balance":
    let
      rng = HmacDrbgContext.new()
      kp = mkEdKeyPair(rng)
      cid = mkChannelId(2)
      note = mkUtxo(value = 100, pkSeed = 1)
      body = MantleTx(ops: @[createChannelWithdrawOp(
        ChannelWithdrawPayload(channel: cid, inputs: Inputs(noteIds: @[note.id])))])
      txHash = mantleTxHash(body).get
      stx = SignedMantleTx(
        tx: body,
        opProofs: @[OpProof(
          kind: opfChannelWithdraw,
          channelWithdrawOpProof: ChannelMultiSigProof(
            signatures: @[sign(kp.seckey, txHash)],
            indexes: @[ChannelKeyIndex(0)]))],
      )
      vtx = mkValidTx(mkHashedSignedTx(stx, txHash))
    var
      s0 = mkChannelState([note], cid, kp.pubkey, [note])
      r = s0.tryApplyTx(
        vtx, epoch = EpochNumber(0), slot = 0'u64, cfg = testLedgerConfig,
        verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
    check r.isOk
    let balance = r.get
    # Bridged funds never enter or leave the UTXO set, so a channel op can
    # never fund its own fees — a Transfer op in the same tx must.
    check balance == Balance.zero
    check s0.mandatory_fees(vtx).get.executionGas == Gas(59)
    check s0.latestUtxos.len == 1
    check s0.latestUtxos.contains(note.id)
    check s0.mantleLedger.channelNotes.isEmpty

  test "ChannelWithdraw releases a note for a subsequent Transfer in the same transaction":
    let
      cid = mkChannelId(2)
      note = mkUtxo(value = 100, pkSeed = 1)
      outNote = mkNote(80, pkSeed = 2)
      transfer = TransferPayload(
        inputs: Inputs(noteIds: @[note.id]),
        outputs: Outputs(notes: @[outNote]))
      minted = Utxo(opId: opId(transfer).get, outputIndex: 0, note: outNote)
      vtx = block:
        var stx = txWithPlaceholderProofs([
          createChannelWithdrawOp(
            ChannelWithdrawPayload(channel: cid, inputs: Inputs(noteIds: @[note.id]))),
          createTransferOp(transfer)])
        let txHash = mantleTxHash(stx.tx).get
        stx.opProofs[0].channelWithdrawOpProof = ChannelMultiSigProof(
          signatures: @[sign(testTxKeyPair.seckey, txHash)],
          indexes: @[ChannelKeyIndex(0)])
        validateMantleTxStateless(mkHashedSignedTx(stx, txHash)).get
    var s0 = mkChannelState([note], cid, testTxKeyPair.pubkey, [note])
    check:
      s0.tryApplyTx(
        vtx, 0, 0, testLedgerConfig, acceptAllPoq, acceptAllZkSig
      ).get == 20'u64.to(Balance)
      s0.mantleLedger.channelNotes.isEmpty
      s0.latestUtxos.len == 1
      not s0.latestUtxos.contains(note.id)
      s0.latestUtxos.contains(minted.id)

  test "ChannelTransfer keeps the balance at zero while rewriting the notes":
    let
      rng = HmacDrbgContext.new()
      kp = mkEdKeyPair(rng)
      cid = mkChannelId(3)
      note = mkUtxo(value = 100, pkSeed = 1)
      reassigned = mkNote(100, pkSeed = 2)
      op = ChannelTransferPayload(
        channel: cid, inputs: Inputs(noteIds: @[note.id]), outputs: Outputs(notes: @[reassigned]))
      body = MantleTx(ops: @[createChannelTransferOp(op)])
      txHash = mantleTxHash(body).get
      stx = SignedMantleTx(
        tx: body,
        opProofs: @[OpProof(
          kind: opfChannelTransfer,
          channelTransferOpProof: ChannelMultiSigProof(
            signatures: @[sign(kp.seckey, txHash)],
            indexes: @[ChannelKeyIndex(0)]))],
      )
      vtx = mkValidTx(mkHashedSignedTx(stx, txHash))
    var
      s0 = mkChannelState([note], cid, kp.pubkey, [note])
      r = s0.tryApplyTx(
        vtx, epoch = EpochNumber(0), slot = 0'u64, cfg = testLedgerConfig,
        verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
    check r.isOk
    let
      balance = r.get
      minted = Utxo(opId: opId(op).get, outputIndex: 0, note: reassigned)
    check:
      balance == Balance.zero
      s0.mandatory_fees(vtx).get.executionGas == Gas(59)
      not s0.latestUtxos.contains(note.id)
      s0.latestUtxos.contains(minted.id)
      s0.mantleLedger.channelNotes.isChannelNoteOf(minted.id, cid)

  test "a regular Transfer cannot spend a channel note → ChannelNoteSpend":
    let
      rng = HmacDrbgContext.new()
      kp = mkEdKeyPair(rng)
      cid = mkChannelId(4)
      note = mkUtxo(value = 100, pkSeed = 1)
    var
      s0 = mkChannelState([note], cid, kp.pubkey, [note])
      tx = mkValidTransferTx([note.id], [mkNote(100, pkSeed = 2)])
      r = s0.tryApplyTx(
        tx, epoch = EpochNumber(0), slot = 0'u64, cfg = testLedgerConfig,
        verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
    check r.error == ChannelNoteSpend

suite "Ledger[Id] map ops":
  test "init seeds one (id, state); hasState returns true for seeded, false for missing":
    let
      seed = mkState(@[mkUtxo()])
      id = mkId(0x01)
      l = initLedger(id, seed, testLedgerConfig)
    check:
      l.hasState(id)
      not l.hasState(mkId(0x02))

  test "commitUpdate overwrites":
    var l = initLedger(mkId(0x01), mkState(@[]), testLedgerConfig)
    let
      id2 = mkId(0x02)
      st2 = mkState(@[mkUtxo(value = 7, pkSeed = 7)])
    l.commitUpdate(id2, st2)
    check:
      l.state(id2).isSome
      l.state(id2).get.latestUtxos.len == 1

  test "pruneStateAt removes existing state; missing key is a safe no-op":
    var l = initLedger(mkId(0x01), mkState(@[]), testLedgerConfig)
    l.pruneStateAt(mkId(0x01))
    check l.state(mkId(0x01)).isNone
    l.pruneStateAt(mkId(0x99))
    check l.state(mkId(0x99)).isNone

suite "prepareUpdate — no-verify paths":
  test "parent missing → ParentNotFound":
    let
      l = initLedger(mkId(0x01), mkState(@[]), testLedgerConfig)
      r = l.prepareUpdateWithHeader(
        parentId = mkId(0xff),
        slot = 1'u64,
        proof = mkProof(),
        txs = @[],
      )
    check r.isErr
    check r.error == ParentNotFound

  test "empty tx list → state unchanged, no commit":
    let
      parent = mkState(@[mkUtxo()])
      id0 = mkId(0x01)
      l = initLedger(id0, parent, testLedgerConfig)
      id1 = mkId(0x02)
      r = l.prepareUpdateWithHeader(
        parentId = id0,
        slot = 1'u64,
        proof = mkProof(),
        txs = @[],
      )
    check r.isOk
    let preparedState = r.get
    check preparedState.latestUtxos == parent.latestUtxos
    check l.state(id1).isNone # not committed

suite "tryApplyTx — happy path (Rust-generated fixture)":
  # Uses a pre-generated proof tied to this exact tx shape. Any change to
  # the inputs/outputs/values requires regenerating the fixture.
  setup:
    check installZksignVk(zksignFixtureVk)

  test "single OpTransfer (balanced) verifies and clears the input":
    let
      input = mkUtxoWithPk(mkRealZkPubKey(1), value = 100)
    var
      s0 = mkState([input])
      r = s0.tryApplyTx(
        mkFixtureTransferTx(input), epoch = EpochNumber(0), slot = 0'u64,
        cfg = testLedgerConfig, verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
    check r.isOk

    let balance = r.get
    check balance == Balance.zero
    check s0.latestUtxos.len == 1
    check not s0.latestUtxos.contains(input.id)

  test "tx application preserves the epoch tracker and SDP registry":
    # Guards against ops rebuilding LedgerState and resetting omitted fields.
    # Channel deposit/withdraw need a tx-level fixture (no Nim-side prover).
    let
      input = mkUtxoWithPk(mkRealZkPubKey(1), value = 100)
      lockedElsewhere = mkUtxo(value = 50, pkSeed = 8)
    var s0 = mkState([input, lockedElsewhere])
    let declaration = DeclarationMessage(
      serviceType: ServiceType.bn,
      locators: @[],
      providerId: mkProvider(8),
      serviceNoteId: lockedElsewhere.id,
      zkId: lockedElsewhere.note.zkPublicKey,
    )
    discard installTestDeclaration(s0.sdp, declaration, epoch = 1)
    let prevEpochs = s0.epochs
    let r = s0.tryApplyTx(
      mkFixtureTransferTx(input), epoch = EpochNumber(0), slot = 0'u64,
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
    check r.isOk
    check s0.epochs == prevEpochs
    check declarationId(declaration) in s0.sdp.state.declarations

# Suites below need a valid `OpProof` per transfer op — i.e. a zksign proof
# generated for that op's input pks + tx hash. nimbos has no Nim-side prover
# yet (only the verifier); re-enable these tests once a prover lands.
when false:
  suite "tryApplyTx — multi-op":
    test "two balanced Transfer ops → balance == 0, both applied":
      let
        in1 = mkUtxo(value = 100, pkSeed = 1)
        in2 = mkUtxo(value = 50, pkSeed = 2)
        s0 = mkState([in1, in2])
        op1 = createTransferOp(
          TransferPayload(
            inputs: Inputs(noteIds: @[in1.id]),
            outputs: Outputs(notes: @[mkNote(100, pkSeed = 3)]),
          )
        )
        op2 = createTransferOp(
          TransferPayload(
            inputs: Inputs(noteIds: @[in2.id]),
            outputs: Outputs(notes: @[mkNote(50, pkSeed = 4)]),
          )
        )
        stx = SignedMantleTx(
          tx: MantleTx(ops: @[op1, op2]),
          opProofs: @[
            OpProof(kind: opfTransfer, transferProof: default(ZkSigProof)),
            OpProof(kind: opfTransfer, transferProof: default(ZkSigProof)),
          ],
        )
        tx = mkValidTx(stx)
        r = s0.tryApplyTx(
          tx, epoch = EpochNumber(0), slot = 0'u64,
          verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
      check r.isOk
      let res = r.get
      check res.balance == Balance.zero
      check res.state.latestUtxos.len == 2
      check not res.state.latestUtxos.contains(in1.id)
      check not res.state.latestUtxos.contains(in2.id)

    test "two ops, second has wrong proof kind → PermanentInvalidTxProof":
      let
        in1 = mkUtxo(value = 100, pkSeed = 1)
        in2 = mkUtxo(value = 50, pkSeed = 2)
        s0 = mkState([in1, in2])
        op1 = createTransferOp(
          TransferPayload(
            inputs: Inputs(noteIds: @[in1.id]),
            outputs: Outputs(notes: @[mkNote(100, pkSeed = 3)]),
          )
        )
        op2 = createTransferOp(
          TransferPayload(
            inputs: Inputs(noteIds: @[in2.id]),
            outputs: Outputs(notes: @[mkNote(50, pkSeed = 4)]),
          )
        )
        stx = SignedMantleTx(
          tx: MantleTx(ops: @[op1, op2]),
          opProofs: @[
            OpProof(kind: opfTransfer, transferProof: default(ZkSigProof)),
            OpProof(kind: opfChannelInscribe, ed25519SigProof: default(Ed25519SigProof)),
          ],
        )
        tx = mkValidTx(stx)
        r = s0.tryApplyTx(
          tx, epoch = EpochNumber(0), slot = 0'u64,
          verifyPoq = acceptAllPoq, verifyZk = verifyZkSig)
      check r.isErr
      check r.error == PermanentInvalidTxProof

  suite "tryApplyTxns":
    test "balanced tx → state advances":
      let
        input = mkUtxo(value = 100, pkSeed = 1)
        s0 = mkState([input])
        tx = mkValidTransferTx([input.id], [mkNote(100, pkSeed = 2)])
        r = s0.tryApplyTxns([tx], slot = 0'u64, verifyPoq = acceptAllPoq)
      check r.isOk
      check r.get.latestUtxos.len == 1

    test "underspending (output > input) → InsufficientBalance":
      let
        input = mkUtxo(value = 100, pkSeed = 1)
        s0 = mkState([input])
        tx = mkValidTransferTx([input.id], [mkNote(60, pkSeed = 2), mkNote(50, pkSeed = 3)])
          # sum 110 > input 100
        r = s0.tryApplyTxns([tx], slot = 0'u64, verifyPoq = acceptAllPoq)
      check r.isErr
      check r.error == InsufficientBalance

    test "surplus below fee (input > output) → InsufficientBalance":
      let
        input = mkUtxo(value = 100, pkSeed = 1)
        s0 = mkState([input])
        tx = mkValidTransferTx([input.id], [mkNote(50, pkSeed = 2)]) # surplus 50 < fee
        r = s0.tryApplyTxns([tx], slot = 0'u64, verifyPoq = acceptAllPoq)
      check r.isErr
      check r.error == InsufficientBalance

  suite "prepareUpdate — verify paths":
    test "happy path with one transfer + commit":
      var l = initLedger(
        mkId(0x01), mkState([mkUtxo(value = 100, pkSeed = 1)]), testLedgerConfig
      )
      let
        input = mkUtxo(value = 100, pkSeed = 1)
        tx = mkValidTransferTx([input.id], [mkNote(100, pkSeed = 2)])
        r = l.prepareUpdateWithHeader(
          parentId = mkId(0x01),
          slot = 1'u64,
          proof = mkProof(),
          txs = [tx],
        )
      check r.isOk
      l.commitUpdate(mkId(0x02), r.get)
      check l.state(mkId(0x02)).isSome
      check l.state(mkId(0x02)).get.latestUtxos.len == 1
      check not l.state(mkId(0x02)).get.latestUtxos.contains(input.id)

    test "surplus below fee → InsufficientBalance":
      let
        input = mkUtxo(value = 100, pkSeed = 1)
        l = initLedger(mkId(0x01), mkState([input]), testLedgerConfig)
        tx = mkValidTransferTx([input.id], [mkNote(50, pkSeed = 2)]) # 100 in, 50 out
        r = l.prepareUpdateWithHeader(
          parentId = mkId(0x01),
          slot = 1'u64,
          proof = mkProof(),
          txs = [tx],
        )
      check r.isErr
      check r.error == InsufficientBalance

    test "multi-block IBD: 3 prepare+commit cycles":
      # Walks the same prepare→commit sequence the chain module will eventually
      # drive. Each block consumes the prior block's output as its input.
      var l = initLedger(
        mkId(0x00), mkState([mkUtxo(value = 100, pkSeed = 1)]), testLedgerConfig
      )
      # Block 1: spend genesis utxo into a new note (pk=2)
      let
        input1 = mkUtxo(value = 100, pkSeed = 1)
        tx1 = mkValidTransferTx([input1.id], [mkNote(100, pkSeed = 2)])
        r1 = l.prepareUpdateWithHeader(
          parentId = mkId(0x00),
          slot = 1'u64,
          proof = mkProof(),
          txs = [tx1],
        )
      check r1.isOk
      l.commitUpdate(mkId(0x01), r1.get)

      let
        tx1OpId = opId(
          TransferPayload(
            inputs: Inputs(noteIds: @[input1.id]),
            outputs: Outputs(notes: @[mkNote(100, pkSeed = 2)]),
          )
        ).get
        utxoAfter1 = Utxo(
          opId: tx1OpId, outputIndex: 0, note: mkNote(100, pkSeed = 2)
        )
      check l.state(mkId(0x01)).get.latestUtxos.contains(utxoAfter1.id)

      let
        tx2 = mkValidTransferTx([utxoAfter1.id], [mkNote(100, pkSeed = 3)])
        r2 = l.prepareUpdateWithHeader(
          parentId = mkId(0x01),
          slot = 2'u64,
          proof = mkProof(),
          txs = [tx2],
        )
      check r2.isOk
      l.commitUpdate(mkId(0x02), r2.get)

      let
        tx2OpId = opId(
          TransferPayload(
            inputs: Inputs(noteIds: @[utxoAfter1.id]),
            outputs: Outputs(notes: @[mkNote(100, pkSeed = 3)]),
          )
        ).get
        utxoAfter2 = Utxo(
          opId: tx2OpId, outputIndex: 0, note: mkNote(100, pkSeed = 3)
        )

      let
        tx3 = mkValidTransferTx(
          [utxoAfter2.id], [mkNote(60, pkSeed = 4), mkNote(40, pkSeed = 5)]
        )
        r3 = l.prepareUpdateWithHeader(
          parentId = mkId(0x02),
          slot = 3'u64,
          proof = mkProof(),
          txs = [tx3],
        )
      check r3.isOk
      l.commitUpdate(mkId(0x03), r3.get)

      check l.state(mkId(0x00)).isSome
      check l.state(mkId(0x01)).isSome
      check l.state(mkId(0x02)).isSome
      check l.state(mkId(0x03)).isSome
      check l.state(mkId(0x03)).get.latestUtxos.len == 2

      check not l.state(mkId(0x03)).get.latestUtxos.contains(input1.id)
      check not l.state(mkId(0x03)).get.latestUtxos.contains(utxoAfter1.id)
      check not l.state(mkId(0x03)).get.latestUtxos.contains(utxoAfter2.id)

suite "tryApplyTx — SDP":
  test "declare locks note; withdraw unlocks after finalization":
    let input = mkUtxo(value = 200, pkSeed = 1)
    var state = mkState([input])
    let declaration = DeclarationMessage(
      serviceType: ServiceType.bn,
      locators: @[],
      providerId: mkProvider(1),
      serviceNoteId: input.id,
      zkId: input.note.zkPublicKey,
    )
    let declId = installTestDeclaration(state.sdp, declaration, epoch = 1)
    check declId in state.sdp.state.declarations

    let spendOp = TransferPayload(
      inputs: Inputs(noteIds: @[input.id]),
      outputs: Outputs(notes: @[mkNote(200, pkSeed = 2)]),
    )
    let locked = state.cryptarchiaLedger.applyTransferState(
      state.sdp.state.serviceNotes, state.mantleLedger.channelNotes, spendOp,
    )
    check locked.error == LedgerError.ServiceNote

    let withdraw = WithdrawMessage(
      declarationId: declId,
      nonce: nonce(1, 1),
    )
    installTestWithdraw(state.sdp, withdraw, withdrawAt = 5)
    state.sdp.state = finalizeWithdrawals(state.sdp.state, 5)
    let stillLocked = state.cryptarchiaLedger.applyTransferState(
      state.sdp.state.serviceNotes, state.mantleLedger.channelNotes, spendOp,
    )
    check stillLocked.isErr

    state.sdp.state = finalizeWithdrawals(state.sdp.state, 6)
    let unlocked = state.cryptarchiaLedger.applyTransferState(
      state.sdp.state.serviceNotes, state.mantleLedger.channelNotes, spendOp,
    )
    check unlocked.isOk

suite "ledger — sdp withdrawal through the epoch boundary":
  test "a withdrawn provider is paid for its last served epoch at withdraw_at + 1":
    # Payout reads the frozen reward target, so its order against the
    # removal is not observable here. The test pins the timing-table rows
    # e+1 to e+3 through the header path. No committed fixture signs an
    # SDP_ACTIVE transaction, so the report goes through the registry op
    # with the zksign fixture proof.
    check installZksignVk(zksignFixtureVk)
    let
      noteA = mkUtxoWithPk(mkRealZkPubKey(1), value = 200)
      noteB = mkUtxo(value = 200, pkSeed = 2)
      declarationA = DeclarationMessage(
        serviceType: ServiceType.bn,
        locators: @[],
        providerId: mkProvider(1),
        serviceNoteId: noteA.id,
        zkId: noteA.note.zkPublicKey,
      )
      declarationB = DeclarationMessage(
        serviceType: ServiceType.bn,
        locators: @[],
        providerId: mkProvider(2),
        serviceNoteId: noteB.id,
        zkId: noteB.note.zkPublicKey,
      )
    var s = LedgerState.fromUtxos(
      [noteA, noteB], default(FieldElement),
      SdpRegistry.init(testSdpRecord(), testBlendLotteryParams),
      testLedgerConfig).expect("seed")
    let
      declIdA = installTestDeclaration(s.sdp, declarationA, epoch = 0)
      declIdB = installTestDeclaration(s.sdp, declarationB, epoch = 0)
    s.sdp = onEpochStarted(s.sdp, 0)

    # Epoch 1: A withdraws. So withdraw_at is 3.
    s = s.tryApplyHeader(100'u64, mkProof(), [], testLedgerConfig).expect("epoch 1")
    let infoA = getDeclaration(s.sdp.state, declIdA).get()
    s.sdp = applySdpWithdraw(s.sdp, WithdrawMessage(
      declarationId: declIdA, nonce: nonce(0, 1)), infoA, 1)

    # Epoch 2 is the last epoch A serves. Its income is 1000.
    s = s.tryApplyHeader(200'u64, mkProof(), [], testLedgerConfig).expect("epoch 2")
    check s.sdp.activeBlendProviders(2).len == 2
    s.sdp.blendRewards = s.sdp.blendRewards.addIncome(1000).expect("income")

    # Epoch 3: the boundary freezes epoch 2 as the reward target. A
    # reports its epoch-2 activity at withdraw_at.
    s = s.tryApplyHeader(300'u64, mkProof(), [], testLedgerConfig).expect("epoch 3")
    check s.sdp.activeBlendProviders(3).len == 1
    let
      indexA = s.sdp.blendRewards.target.get.state.providers.get(
        declarationA.providerId).get.index
      report = ActiveMessage(
        declarationId: declIdA,
        nonce: nonce(0, 5),
        metadata: mkActivity(findRho(indexA, 2), epoch = 2, keySeed = 3))
    s.sdp = tryApplySdpActive(
      s.sdp, report, loadProof(zksignFixtureProof),
      loadTxHash(zksignFixturePublic), 3, acceptAllPoq, verifyZkSig).expect(
        "report at withdraw_at")

    # Epoch 4: the boundary pays A for epoch 2. Then it removes A and
    # unlocks the note of A. The reward note enters the live UTXO set.
    # The base is 1000 div 2 = 500. The only submitter is premium, so it
    # gets two times the base.
    s = s.tryApplyHeader(400'u64, mkProof(), [], testLedgerConfig).expect("epoch 4")
    let reward = Utxo(
      opId: rewardOpId(ServiceType.bn, 2),
      outputIndex: 0,
      note: Note(value: 1000, zkPublicKey: declarationA.zkId))
    check s.latestUtxos.contains(reward.id)
    check getDeclaration(s.sdp.state, declIdA).isNone
    check getServiceNote(s.sdp.state, noteA.id).isNone
    check getDeclaration(s.sdp.state, declIdB).isSome

  test "prepareUpdate commits registry state from parent":
    let input = mkUtxo(value = 200, pkSeed = 3)
    var parent = mkState([input])
    let declaration = DeclarationMessage(
      serviceType: ServiceType.bn,
      locators: @[],
      providerId: mkProvider(3),
      serviceNoteId: input.id,
      zkId: input.note.zkPublicKey,
    )
    discard installTestDeclaration(parent.sdp, declaration, epoch = 1)
    let id0 = mkId(0x10)
    var l = initLedger(id0, parent, testLedgerConfig)
    let r = l.prepareUpdateWithHeader(
      parentId = id0,
      slot = 1'u64,
      proof = mkProof(),
      txs = @[],
    )
    check r.isOk
    l.commitUpdate(mkId(0x11), r.get)
    check declarationId(declaration) in l.state(mkId(0x11)).get.sdp.state.declarations

suite "block rewards — per-block leader crediting":
  # At every stake these fixtures reach, the interpolation weight pins at
  # A_SCALE, so one block emits a leader share of 38.
  const emission = 38'u64

  test "an empty block credits the pool with the block emission":
    # `pending` is private; it surfaces in `leadersRewards` once the next
    # epoch rotation rolls it in.
    var s = mkState([mkUtxo()])
    s = s.tryApplyHeader(1'u64, mkProof(), [], testLedgerConfig).expect("header")
    s = s.tryApplyTxns(
      [], slot = 1'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq,
      verifyZk = verifyZkSig).expect("txns")
    check s.cryptarchiaLedger.leader.leadersRewards == 0
    s = s.tryApplyHeader(100'u64, mkProof(), [], testLedgerConfig).expect("rotation")
    check s.cryptarchiaLedger.leader.leadersRewards == emission

  test "each applied block advances the block number":
    var s = mkState([mkUtxo()])
    check s.blockNumber == 0'u64
    s = s.tryApplyTxns(
      [], slot = 1'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq,
      verifyZk = verifyZkSig).expect("block 1")
    s = s.tryApplyTxns(
      [], slot = 2'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq,
      verifyZk = verifyZkSig).expect("block 2")
    check:
      s.blockNumber == 2'u64
      s.feeWindow.summedFees == u128(0)

  test "pooled fees enter the window and tips top up the leader share":
    # No in-tree transfer fixture carries a surplus, so the fee split is
    # driven through the block-closing step directly. The window holds the
    # fee net of the 10% PoW share: 700 - 70 = 630.
    let
      s0 = mkState([mkUtxo()])
      s1 = s0.creditBlockRewards(
        totalFeeCollected = GasCost(700), totalFeeTip = GasCost(250),
        cfg = testLedgerConfig).expect("credited")
    check:
      s1.blockNumber == 1'u64
      s1.feeWindow.summedFees == u128(630)
      s1.cryptarchiaLedger.leader.leadersRewards == 0
    let rolled = s1.tryApplyHeader(100'u64, mkProof(), [], testLedgerConfig)
      .expect("rotation")
    check rolled.cryptarchiaLedger.leader.leadersRewards == emission + 250

  test "a rotating block credits the epoch it opens, not the one it closes":
    var s = mkState([mkUtxo()])
    s = s.tryApplyHeader(1'u64, mkProof(), [], testLedgerConfig).expect("header")
    s = s.tryApplyTxns(
      [], slot = 1'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq,
      verifyZk = verifyZkSig).expect("txns")
    # The rotation rolls epoch 0's pending pool; the rotating block's own
    # reward is credited afterwards, so it belongs to epoch 1.
    s = s.tryApplyHeader(100'u64, mkProof(), [], testLedgerConfig).expect("rotation")
    s = s.tryApplyTxns(
      [], slot = 100'u64, blockId = default(Hash32),
      cfg = testLedgerConfig, verifyPoq = acceptAllPoq,
      verifyZk = verifyZkSig).expect("txns")
    check s.cryptarchiaLedger.leader.leadersRewards == emission
    s = s.tryApplyHeader(200'u64, mkProof(), [], testLedgerConfig).expect("rotation")
    check s.cryptarchiaLedger.leader.leadersRewards == 2 * emission

  test "each block accrues the blend share as epoch income":
    # The same fixtures emit a blend share of 57 (60% against leader's 38).
    var s = mkState([mkUtxo()])
    s = s.creditBlockRewards(GasCost(0), GasCost(0), testLedgerConfig).expect("credited")
    check s.sdp.blendRewards.epochIncome == 57
    s = s.creditBlockRewards(GasCost(0), GasCost(0), testLedgerConfig).expect("credited")
    check s.sdp.blendRewards.epochIncome == 114

  test "a rotation without blend providers mints nothing, resets income":
    var s = mkState([mkUtxo()])
    s = s.creditBlockRewards(GasCost(0), GasCost(0), testLedgerConfig).expect("credited")
    let utxosBefore = s.latestUtxos.len
    s = s.tryApplyHeader(100'u64, mkProof(), [], testLedgerConfig).expect("rotation")
    check s.latestUtxos.len == utxosBefore
    check s.sdp.blendRewards.target.isNone
    check s.sdp.blendRewards.epochIncome == 0

  test "toLedgerError: maps EncodingError variants correctly":
    check toLedgerError(EncodingError.UnsupportedOpcode) == LedgerError.UnsupportedOp
    check toLedgerError(EncodingError.LengthExceeded) == LedgerError.PermanentInvalidTxProof
    check toLedgerError(EncodingError.ProofCountMismatch) == LedgerError.PermanentInvalidTxProof
    check toLedgerError(EncodingError.MultiSigCountExceeded) == LedgerError.PermanentInvalidTxProof

suite "PoW reward pool":
  # testLedgerConfig.pow: a pool of 1_000_000, a rate divisor of 100
  # (1 * 10 * N_b with N_b = 10) and a share of 10/100.

  test "fromGenesis seeds the PoW pool and the reward per claim":
    let s = LedgerState.fromGenesis(
      testValidGenesisTx(), default(Hash32), default(FieldElement),
      testSdpRegistry(), testLedgerConfig).expect("genesis state")
    check:
      s.pow.rewardPool == 1_000_000'u64
      s.pow.epochReward == 10_000'u64 # 1_000_000 * 1 div 100
      s.pow.pendingRefill == 0'u64

  test "creditBlockRewards diverts the PoW share and pools the net fee":
    # The stake equals STAKE_TARGET + FEE_AVG_NUMERATOR * 900. So with a
    # pooled fee of 900 the interpolation weight is 0 and each share is the
    # pooled fee times 4/10 or 6/10. With the full fee of 1_000 pooled, the
    # shares are 396 and 595.
    let
      s0 = mkState([mkUtxo(value = 3_009_460_800'u64, pkSeed = 1)])
      s1 = s0.creditBlockRewards(GasCost(1_000), GasCost(0), testLedgerConfig)
        .expect("credited")
    check:
      s1.pow.pendingRefill == 100'u64
      s1.feeWindow.summedFees == u128(900)
      s1.sdp.blendRewards.epochIncome == 540'u64
    let rolled = s1.tryApplyHeader(100'u64, mkProof(), [], testLedgerConfig)
      .expect("rotation")
    check rolled.cryptarchiaLedger.leader.leadersRewards == 360'u64
    # 19 * 10 div 100 = 1: the share rounds down, and it adds to the 100.
    let second = s1.creditBlockRewards(GasCost(19), GasCost(0), testLedgerConfig)
      .expect("credited")
    check second.pow.pendingRefill == 101'u64
    # A share of 0 switches the refill off. The full fee is pooled.
    var noShare = testLedgerConfig
    noShare.pow.powShare = 0
    let unshared = s0.creditBlockRewards(GasCost(1_000), GasCost(0), noShare)
      .expect("credited")
    check:
      unshared.pow.pendingRefill == 0'u64
      unshared.feeWindow.summedFees == u128(1_000)

  test "the epoch boundary moves the refill into the pool":
    let
      s1 = mkState([mkUtxo()]).creditBlockRewards(
        GasCost(1_000), GasCost(0), testLedgerConfig).expect("credited")
      next = s1.tryApplyHeader(100'u64, mkProof(), [], testLedgerConfig)
        .expect("epoch 1")
    check:
      next.pow.rewardPool == 1_000_100'u64
      next.pow.pendingRefill == 0'u64
      next.pow.epochReward == 10_001'u64 # 1_000_100 div 100
    # A jump over two blockless epochs adds the refill one time only.
    let jumped = s1.tryApplyHeader(300'u64, mkProof(), [], testLedgerConfig)
      .expect("epoch 3")
    check:
      jumped.epochs.activeEpoch.epoch == 3
      jumped.pow.rewardPool == 1_000_100'u64

{.pop.}
