# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Incremental candidate-block transaction builder over `LedgerState`.

{.push raises: [], gcsafe.}

import
  ./ledger,
  ../core/types

type
  TxPreviewKind* {.pure.} = enum
    Ready
    MissingNote
    Unpayable

  TxPreview = object
    case kind*: TxPreviewKind
    of TxPreviewKind.Ready:
      tip*: GasCost
    of TxPreviewKind.MissingNote:
      missingNote*: NoteId
    of TxPreviewKind.Unpayable:
      discard

  BlockTxBuilder* = object
    state*: LedgerState
    cfg*: LedgerConfig
    slot*: SlotNumber
    totals*: BlockTxTotals

const unpayable = TxPreview(kind: TxPreviewKind.Unpayable)

func initBlockTxBuilder*(
    state: sink LedgerState, cfg: LedgerConfig, slot: SlotNumber
): BlockTxBuilder =
  BlockTxBuilder(state: state, cfg: cfg, slot: slot)

func put(utxos: var UtxoMap, u: Utxo) =
  utxos = utxos.insert(u.id, (utxo: u, leafIndex: 0))

func previewChannelWithdraw(
    utxos: UtxoMap,
    channelNotes: var ChannelNotes,
    cw: ChannelWithdrawPayload,
): Result[void, TxPreview] =
  for inputId in cw.inputs.noteIds:
    channelNotes = channelNotes.unregisterChannelNote(inputId, cw.channel).valueOr:
      if inputId notin utxos:
        return err(TxPreview(kind: TxPreviewKind.MissingNote, missingNote: inputId))
      return err(unpayable)
  ok()

func previewChannelTransfer(
    utxos: var UtxoMap,
    channelNotes: var ChannelNotes,
    ct: ChannelTransferPayload,
    insertOutputs: bool,
): Result[void, TxPreview] =
  var outflow, inflow: UInt128
  for outNote in ct.outputs.notes:
    outflow += outNote.value.u128
  for inputId in ct.inputs.noteIds:
    let entry = utxos.get(inputId).valueOr:
      return err(TxPreview(kind: TxPreviewKind.MissingNote, missingNote: inputId))
    channelNotes = channelNotes.unregisterChannelNote(inputId, ct.channel).valueOr:
      return err(unpayable)
    if insertOutputs:
      utxos = utxos.remove(inputId)
    inflow += entry.utxo.note.value.u128
  if inflow != outflow or outflow > high(TokenValue).u128:
    return err(unpayable)
  if insertOutputs:
    let ctOpId = opId(ct).valueOr:
      return err(unpayable)
    for i, outNote in ct.outputs.notes:
      let
        u = Utxo(opId: ctOpId, outputIndex: uint64(i), note: outNote)
        uid = u.id
      utxos = utxos.insert(uid, (utxo: u, leafIndex: 0))
      channelNotes = channelNotes.registerChannelNote(uid, ct.channel).valueOr:
        return err(unpayable)
  ok()

func previewTransfer(
    utxos: var UtxoMap,
    serviceNotes: ServiceNotes,
    channelNotes: ChannelNotes,
    tr: TransferPayload,
    insertOutputs: bool,
): Result[Balance, TxPreview] =
  var delta = Balance.zero
  for inputId in tr.inputs.noteIds:
    if inputId in serviceNotes:
      return err(unpayable)
    if channelNotes.isChannelNote(inputId):
      return err(TxPreview(kind: TxPreviewKind.MissingNote, missingNote: inputId))
    let entry = utxos.get(inputId).valueOr:
      return err(TxPreview(kind: TxPreviewKind.MissingNote, missingNote: inputId))
    utxos = utxos.remove(inputId)
    delta = delta.checkedAdd(entry.utxo.note.value.to(Balance)).valueOr:
      return err(unpayable)
  for outNote in tr.outputs.notes:
    delta = delta.checkedSub(outNote.value.to(Balance)).valueOr:
      return err(unpayable)
  if insertOutputs:
    let trOpId = opId(tr).valueOr:
      return err(unpayable)
    for i, outNote in tr.outputs.notes:
      utxos.put(Utxo(opId: trOpId, outputIndex: uint64(i), note: outNote))
  ok(delta)

func previewTip*(
    b: BlockTxBuilder, tx: ValidSignedMantleTx, totalCost: GasCost
): TxPreview =
  ## Lightweight UTXO/channel balance preview without verifying heavy ZK or
  ## channel proofs, returning `Ready(tip)`, `MissingNote(noteId)`, or `Unpayable`.
  var
    balance = Balance.zero
    utxos = b.state.cryptarchiaLedger.latestUtxos.utxos
    leader = b.state.cryptarchiaLedger.leader
    pow = b.state.pow
    channelNotes = b.state.mantleLedger.channelNotes
  for i, op in tx.tx.ops:
    let hasMoreOps = i < tx.tx.ops.high
    case op.payload.kind
    of ChannelWithdraw:
      previewChannelWithdraw(utxos, channelNotes, op.payload.channelWithdraw).isOkOr:
        return error
    of ChannelTransfer:
      previewChannelTransfer(
        utxos, channelNotes, op.payload.channelTransfer, hasMoreOps,
      ).isOkOr:
        return error
    of LeaderClaim:
      template lc: untyped = op.payload.leaderClaim
      let (nextLeader, reward) = leader.tryRecordClaim(lc).valueOr:
        return unpayable
      leader = nextLeader
      if hasMoreOps:
        utxos.put(leaderClaimUtxo(lc, reward))
    of ClaimPowReward:
      template claim: untyped = op.payload.claimPowReward
      pow = pow.applyClaimState(
        claim, b.slot, b.state.epochs.activeEpoch.nonce,
        b.state.epochs.previousNonce, b.cfg.pow,
      ).valueOr:
        return unpayable
      if hasMoreOps:
        utxos.put(powClaimUtxo(claim, pow.epochReward))
    of Transfer:
      let delta = previewTransfer(
        utxos, b.state.sdp.state.serviceNotes, channelNotes,
        op.payload.transfer, hasMoreOps,
      ).valueOr:
        return error
      balance = balance.checkedAdd(delta).valueOr:
        return unpayable
    else:
      discard
  let
    diff = balance.checkedSub(totalCost.to(Balance)).valueOr:
      return unpayable
    tip = checked_uint64(diff).valueOr:
      return unpayable
  TxPreview(kind: TxPreviewKind.Ready, tip: tip)

func unlockedNoteIds(
    tx: ValidSignedMantleTx, preState: LeaderState, powEpochReward: Value
): seq[NoteId] =
  var
    leader = preState
    ids: seq[NoteId]
  for op in tx.tx.ops:
    case op.payload.kind
    of Transfer:
      template tr: untyped = op.payload.transfer
      let trOpId = opId(tr).valueOr:
        continue
      for i, outNote in tr.outputs.notes:
        ids.add(Utxo(opId: trOpId, outputIndex: uint64(i), note: outNote).id)
    of ChannelTransfer:
      template ct: untyped = op.payload.channelTransfer
      let ctOpId = opId(ct).valueOr:
        continue
      for i, outNote in ct.outputs.notes:
        ids.add(Utxo(opId: ctOpId, outputIndex: uint64(i), note: outNote).id)
    of LeaderClaim:
      template lc: untyped = op.payload.leaderClaim
      let (nextLeader, reward) = leader.tryRecordClaim(lc).valueOr:
        continue
      leader = nextLeader
      ids.add(leaderClaimUtxo(lc, reward).id)
    of ChannelWithdraw:
      for releasedId in op.payload.channelWithdraw.inputs.noteIds:
        ids.add(releasedId)
    of ClaimPowReward:
      ids.add(powClaimUtxo(op.payload.claimPowReward, powEpochReward).id)
    else:
      discard
  ids

proc tryInclude*(
    b: var BlockTxBuilder,
    tx: ValidSignedMantleTx,
    execGas, storageGas: Gas,
    totalCost: GasCost,
    verifyPoq: ProofOfQuotaVerifier,
    verifyZk: ZkSigVerifier,
): Result[seq[NoteId], LedgerError] =
  ## Attempts to apply `tx` to the candidate block state, enforcing fee, gas,
  ## and block-reward bounds. Commits on success and returns newly created or
  ## released note IDs.
  let
    preState = b.state.cryptarchiaLedger.leader
    powReward = b.state.pow.epochReward
  var
    candidate = b.state
    nextTotals = b.totals
  ?applyTxStep(
    candidate, tx, b.slot, b.cfg, totalCost, execGas, storageGas,
    nextTotals, verifyPoq, verifyZk)
  ?checkBlockRewards(
    candidate, nextTotals.feeCollected, nextTotals.feeTip, b.cfg)
  b.state = move(candidate)
  b.totals = nextTotals
  ok(unlockedNoteIds(tx, preState, powReward))

{.pop.}
