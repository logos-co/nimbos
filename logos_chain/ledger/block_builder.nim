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
  ../core/era/schedule,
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
    state: LedgerState
    cfg: LedgerConfig
    slot: SlotNumber
    totals: BlockTxTotals

const unpayable = TxPreview(kind: TxPreviewKind.Unpayable)

func initBlockTxBuilder*(
    state: sink LedgerState, cfg: LedgerConfig, slot: SlotNumber
): BlockTxBuilder =
  BlockTxBuilder(state: state, cfg: cfg, slot: slot)

func state*(b: BlockTxBuilder): lent LedgerState {.inline.} = b.state
func totals*(b: BlockTxBuilder): lent BlockTxTotals {.inline.} = b.totals

func put(utxos: var UtxoMap, u: Utxo): NoteId {.discardable.} =
  let uid = u.id
  utxos = utxos.insert(uid, (utxo: u, leafIndex: 0))
  uid

func takeRegularInput(
    utxos: var UtxoMap,
    serviceNotes: ServiceNotes,
    channelNotes: ChannelNotes,
    inputId: NoteId,
): Result[Note, TxPreview] =
  if inputId in serviceNotes:
    return err(unpayable)
  if channelNotes.isChannelNote(inputId):
    return err(TxPreview(kind: TxPreviewKind.MissingNote, missingNote: inputId))
  let entry = utxos.get(inputId).valueOr:
    return err(TxPreview(kind: TxPreviewKind.MissingNote, missingNote: inputId))
  utxos = utxos.remove(inputId)
  ok(entry.utxo.note)

func putChannelNote(
    utxos: var UtxoMap,
    channelNotes: var ChannelNotes,
    channel: ChannelId,
    u: Utxo,
): Result[void, TxPreview] =
  channelNotes = channelNotes.registerChannelNote(utxos.put(u), channel).valueOr:
    return err(unpayable)
  ok()

func previewChannelDeposit(
    utxos: var UtxoMap,
    serviceNotes: ServiceNotes,
    channelNotes: var ChannelNotes,
    cd: ChannelDepositPayload,
): Result[void, TxPreview] =
  let cdOpId = opId(cd).valueOr:
    return err(unpayable)
  for i, inputId in cd.inputs.noteIds:
    let note = ?takeRegularInput(utxos, serviceNotes, channelNotes, inputId)
    ?putChannelNote(
      utxos, channelNotes, cd.channel,
      Utxo(opId: cdOpId, outputIndex: uint64(i), note: note))
  ok()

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
      ?putChannelNote(
        utxos, channelNotes, ct.channel,
        Utxo(opId: ctOpId, outputIndex: uint64(i), note: outNote))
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
    let note = ?takeRegularInput(utxos, serviceNotes, channelNotes, inputId)
    delta = delta.checkedAdd(note.value.to(Balance)).valueOr:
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
    of ChannelDeposit:
      previewChannelDeposit(
        utxos, b.state.sdp.state.serviceNotes, channelNotes,
        op.payload.channelDeposit,
      ).isOkOr:
        return error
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

func unlockedNoteIds(tx: ValidSignedMantleTx, pre: LedgerState): seq[NoteId] =
  var
    utxos = pre.cryptarchiaLedger.latestUtxos.utxos
    leader = pre.cryptarchiaLedger.leader
    ids: seq[NoteId]
  for op in tx.tx.ops:
    case op.payload.kind
    of Transfer:
      template tr: untyped = op.payload.transfer
      let trOpId = opId(tr).valueOr:
        continue
      for i, outNote in tr.outputs.notes:
        ids.add(utxos.put(Utxo(opId: trOpId, outputIndex: uint64(i), note: outNote)))
    of ChannelDeposit:
      template cd: untyped = op.payload.channelDeposit
      let cdOpId = opId(cd).valueOr:
        continue
      for i, inputId in cd.inputs.noteIds:
        let entry = utxos.get(inputId).valueOr:
          continue
        ids.add(utxos.put(Utxo(opId: cdOpId, outputIndex: uint64(i), note: entry.utxo.note)))
    of ChannelTransfer:
      template ct: untyped = op.payload.channelTransfer
      let ctOpId = opId(ct).valueOr:
        continue
      for i, outNote in ct.outputs.notes:
        ids.add(utxos.put(Utxo(opId: ctOpId, outputIndex: uint64(i), note: outNote)))
    of LeaderClaim:
      template lc: untyped = op.payload.leaderClaim
      let (nextLeader, reward) = leader.tryRecordClaim(lc).valueOr:
        continue
      leader = nextLeader
      ids.add(utxos.put(leaderClaimUtxo(lc, reward)))
    of ChannelWithdraw:
      ids.add(op.payload.channelWithdraw.inputs.noteIds)
    of ClaimPowReward:
      ids.add(utxos.put(powClaimUtxo(op.payload.claimPowReward, pre.pow.epochReward)))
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
  var
    candidate = b.state
    nextTotals = b.totals
  ?applyTxStep(
    candidate, tx, b.slot, b.cfg, totalCost, execGas, storageGas,
    nextTotals, verifyPoq, verifyZk)
  # The rewards use the era of the slot of the block.
  let era = b.cfg.eras.era_of_slot(b.slot)
  ?checkBlockRewards(
    candidate, nextTotals.feeCollected, nextTotals.feeTip,
    b.cfg.eras.parameters(era).blockRewards, b.cfg)
  let unlocked = unlockedNoteIds(tx, b.state)
  b.state = move(candidate)
  b.totals = nextTotals
  ok(unlocked)

{.pop.}
