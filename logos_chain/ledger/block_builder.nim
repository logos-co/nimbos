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
    epoch*: EpochNumber
    slot*: SlotNumber
    blockExecutionGas*: Gas
    totalFeeCollected*: GasCost
    totalFeeTip*: GasCost

func initBlockTxBuilder*(
    state: sink LedgerState, cfg: LedgerConfig, slot: SlotNumber
): BlockTxBuilder =
  let epoch = state.epochs.activeEpoch.epoch
  BlockTxBuilder(state: state, cfg: cfg, epoch: epoch, slot: slot)

func previewTip*(
    b: BlockTxBuilder, tx: ValidSignedMantleTx, totalCost: GasCost
): TxPreview =
  ## Lightweight UTXO/channel balance preview without verifying heavy ZK or
  ## channel proofs, returning `Ready(tip)`, `MissingNote(noteId)`, or `Unpayable`.
  var
    balance = Balance.zero
    cs = b.state.cryptarchiaLedger
    channelNotes = b.state.mantleLedger.channelNotes
  for op in tx.tx.ops:
    case op.payload.kind
    of ChannelWithdraw:
      channelNotes =
        applyChannelWithdraw(channelNotes, op.payload.channelWithdraw).valueOr(
          channelNotes)
    of LeaderClaim:
      cs = cs.tryApplyLeaderClaim(op.payload.leaderClaim).valueOr:
        return TxPreview(kind: TxPreviewKind.Unpayable)
    of ClaimPowReward:
      template claim: untyped = op.payload.claimPowReward
      let u = Utxo(
        opId: opId(claim), outputIndex: 0,
        note: Note(value: b.state.pow.epochReward, zkPublicKey: claim.publicKey))
      if u.id in cs.latestUtxos:
        return TxPreview(kind: TxPreviewKind.Unpayable)
      cs = cs.insertMintedUtxos([u])
    of Transfer:
      template tr: untyped = op.payload.transfer
      for inputId in tr.inputs.noteIds:
        if inputId in b.state.sdp.state.serviceNotes:
          return TxPreview(kind: TxPreviewKind.Unpayable)
        if channelNotes.isChannelNote(inputId) or inputId notin cs.latestUtxos:
          return TxPreview(kind: TxPreviewKind.MissingNote, missingNote: inputId)
      let r = cs.applyTransferState(
        b.state.sdp.state.serviceNotes, channelNotes, tr).valueOr:
          return TxPreview(kind: TxPreviewKind.Unpayable)
      cs = r.state
      balance = balance.checkedAdd(r.balance).valueOr:
        return TxPreview(kind: TxPreviewKind.Unpayable)
    else:
      discard
  let
    diff = balance.checkedSub(totalCost.to(Balance)).valueOr:
      return TxPreview(kind: TxPreviewKind.Unpayable)
    tip = checked_uint64(diff).valueOr:
      return TxPreview(kind: TxPreviewKind.Unpayable)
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
    of LeaderClaim:
      template lc: untyped = op.payload.leaderClaim
      let (nextLeader, reward) = leader.tryRecordClaim(lc).valueOr:
        continue
      leader = nextLeader
      ids.add(Utxo(
        opId: opId(lc),
        outputIndex: 0,
        note: Note(value: reward, zkPublicKey: lc.publicKey),
      ).id)
    of ChannelWithdraw:
      for releasedId in op.payload.channelWithdraw.inputs.noteIds:
        ids.add(releasedId)
    of ClaimPowReward:
      template claim: untyped = op.payload.claimPowReward
      ids.add(Utxo(
        opId: opId(claim), outputIndex: 0,
        note: Note(value: powEpochReward, zkPublicKey: claim.publicKey)).id)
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
    nextExecGas = b.blockExecutionGas
    nextFeeCollected = b.totalFeeCollected
    nextFeeTip = b.totalFeeTip
  ?applyTxStep(
    candidate, tx, b.epoch, b.slot, b.cfg, totalCost, execGas, storageGas,
    verifyPoq, nextExecGas, nextFeeCollected, nextFeeTip, verifyZk)
  discard ?creditBlockRewards(candidate, nextFeeCollected, nextFeeTip, b.cfg)
  b.state = move(candidate)
  b.blockExecutionGas = nextExecGas
  b.totalFeeCollected = nextFeeCollected
  b.totalFeeTip = nextFeeTip
  ok(unlockedNoteIds(tx, preState, powReward))

{.pop.}
