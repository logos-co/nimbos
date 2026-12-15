# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Bedrock block proposal construction and transaction selection.
## Spec: [Block Construction, Validation and Execution v1.3.0](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-v1.1-block-construction.md)
## Spec: [Execution Market v1.2.0 — Block Construction](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/execution-market.md#block-builder-mechanism-block-construction)

# The links in this file are to Block Construction 1.3.0 and the documents
# of the same commit, the version that this code follows. Block Construction
# 1.6.0 removes `bedrock_version` and changes the header, and this code does
# not follow it yet: https://github.com/logos-co/nimbos/issues/316

{.push raises: [], gcsafe.}

import
  std/[heapqueue, sequtils, tables],
  chronicles,
  ../consensus/consensus_state,
  ../core/era/schedule,
  ../core/types,
  ../ledger/[block_builder, ledger],
  ../mempool,
  ./block_store,
  ./uncle_selection

const
  TxMaturitySlots* = 3'u64
  MaxConsecutiveCandidateMisses = 10

type
  ProposalError* {.pure.} = enum
    UnknownParent      ## `parentBlock` is missing from `consensus`
    SlotNotAfterParent ## `currentSlot <= parentSlot`
    MissingLedgerState ## `ledger.state(parentBlock)` is missing or pruned
    EpochAdvanceFailed ## `advanceEpochAndMarket` failed for `currentSlot`

  Candidate = object
    hash: Hash32
    tx: ValidSignedMantleTx
    queueOrder: int
    txBytes: int
    execGas: Gas
    totalCost: GasCost
    tip: GasCost

func `<`(a, b: Candidate): bool =
  ## `HeapQueue` pops the smallest item, so the highest tip sorts first and
  ## arrival order breaks ties.
  if a.tip != b.tip: a.tip > b.tip else: a.queueOrder < b.queueOrder

func enqueueOrDefer(
    cand: sink Candidate,
    builder: BlockTxBuilder,
    ready: var HeapQueue[Candidate],
    deferredByNote: var Table[NoteId, seq[Candidate]],
) =
  let preview = builder.previewTip(cand.tx, cand.totalCost)
  case preview.kind
  of TxPreviewKind.Ready:
    cand.tip = preview.tip
    ready.push(cand)
  of TxPreviewKind.MissingNote:
    deferredByNote.mgetOrPut(preview.missingNote).add(cand)
  of TxPreviewKind.Unpayable:
    discard

func wakeDeferred(
    unlockedIds: openArray[NoteId],
    builder: BlockTxBuilder,
    ready: var HeapQueue[Candidate],
    deferredByNote: var Table[NoteId, seq[Candidate]],
) =
  if deferredByNote.len == 0:
    return
  for noteId in unlockedIds:
    var waiting: seq[Candidate]
    if deferredByNote.pop(noteId, waiting):
      for w in waiting:
        enqueueOrDefer(w, builder, ready, deferredByNote)

proc collectCandidates(
    m: Mempool,
    builder: BlockTxBuilder,
    currentSlot: SlotNumber,
    gas: GasProfile,
): tuple[ready: HeapQueue[Candidate], deferred: Table[NoteId, seq[Candidate]]] =
  ## Scans mature mempool entries, lazily caching size and execution gas, and
  ## partitions them into ready (tip-ranked) and note-deferred queues.
  var
    ready: HeapQueue[Candidate]
    deferred: Table[NoteId, seq[Candidate]]
    queueOrder = 0
  for hash in m.queue:
    m.txs.withValue(hash, item):
      if currentSlot < item.addedAtSlot + TxMaturitySlots:
        continue

      let
        txBytes = item.byteSize.valueOr:
          let sz = byteLen(item.tx)
          item.byteSize = Opt.some(sz)
          sz
        execGas = item.execGas.valueOr:
          let eg = txExecutionGas(item.tx, gas).valueOr:
            continue
          item.execGas = Opt.some(eg)
          eg
        (totalCost, _, _) =
          builder.state.mandatory_fees(execGas, txBytes).valueOr:
            continue

      let cand = Candidate(
        hash: hash,
        tx: item.tx,
        queueOrder: queueOrder,
        txBytes: txBytes,
        execGas: execGas,
        totalCost: totalCost,
      )
      inc queueOrder
      enqueueOrDefer(cand, builder, ready, deferred)
  (ready, deferred)

proc selectProposalReferences*(
    m: Mempool,
    tipLedgerState: LedgerState,
    cfg: LedgerConfig,
    currentSlot: SlotNumber,
    verifyPoq: ProofOfQuotaVerifier,
    verifyZk: ZkSigVerifier,
    maxTxs: int = MaxBlockTxs,
    maxBytes: int = MaxBlockSize,
): Result[seq[Hash32], ProposalError] =
  ## Selects the hashes to reference, in block order, sorted by descending
  ## priority fee within the count, execution-gas, byte, and fee-sum bounds.
  ## Spec: [Execution Market v1.2.0 — Block Construction](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/execution-market.md#block-builder-mechanism-block-construction)
  # The gas profile and `G_max` come from the era of the slot of the block.
  let
    workingLedger = tipLedgerState.advanceEpochAndMarket(currentSlot, cfg).valueOr:
      return err(ProposalError.EpochAdvanceFailed)
    era = cfg.eras.era_of_slot(currentSlot)
  template record: EraParameters = cfg.eras.parameters(era)

  var
    refs = newSeqOfCap[Hash32](maxTxs)
    builder = initBlockTxBuilder(workingLedger, cfg, currentSlot)
    (ready, deferredByNote) = collectCandidates(
      m, builder, currentSlot, record.gasProfile)
    cumulativeBytes = 0
    consecutiveMisses = 0
    toEvict: seq[Hash32]

  while ready.len > 0 and refs.len < maxTxs:
    let
      cand = ready.pop()
      nextExecutionGas = builder.totals.executionGas.checkedAdd(cand.execGas).valueOr:
        continue
    if cumulativeBytes + cand.txBytes > maxBytes or
        nextExecutionGas > record.executionMarket.maxGasPerBlock:
      inc consecutiveMisses
      if consecutiveMisses >= MaxConsecutiveCandidateMisses:
        break
      continue

    let unlocked = builder.tryInclude(
      cand.tx, cand.execGas, storage_gas(cand.txBytes), cand.totalCost,
      verifyPoq, verifyZk,
    ).valueOr:
      if error == LedgerError.PermanentInvalidTxProof:
        toEvict.add(cand.hash)
      # Only missing UTXO inputs are deferred. Retrying other state failures
      # (e.g. a higher-tip child inscription) after each inclusion would
      # re-run ZkSig/PoQ checks O(included * failed) times; they stay in the
      # mempool for the next block.
      continue

    refs.add(cand.hash)
    cumulativeBytes += cand.txBytes
    consecutiveMisses = 0
    wakeDeferred(unlocked, builder, ready, deferredByNote)

  for h in toEvict:
    warn "Evicting transaction with invalid cryptographic proof from mempool",
      txHash = h
    m.remove(h, moveToGrace = false)

  ok(refs)

proc constructProposal*(
    m: Mempool,
    consensus: ConsensusState,
    blockStore: BlockStore,
    ledger: Ledger[BlockId],
    currentSlot: SlotNumber,
    parentBlock: BlockId,
    proofOfLeadership: ProofOfLeadership,
    leaderSecKey: EdPrivateKey,
): Result[Proposal, ProposalError] =
  ## Full constructor from mempool: selects valid uncle headers and fee-paying
  ## transaction references, constructs the header, signs it with the leader's
  ## private key, and produces the Proposal.
  let parentSlot = consensus.slotOf(parentBlock).valueOr:
    return err(ProposalError.UnknownParent)
  if currentSlot <= parentSlot:
    return err(ProposalError.SlotNotAfterParent)
  let
    tipLedgerState = ledger.state(parentBlock).valueOr:
      return err(ProposalError.MissingLedgerState)
    hashes = ?m.selectProposalReferences(
      tipLedgerState, ledger.config, currentSlot, ledger.poqVerifier,
      ledger.zkSigVerifier)
    uncles = selectUncles(consensus, blockStore, ledger, parentBlock, currentSlot)
    h = initHeader(
      bedrockVersion = ExpectedBedrockVersion,
      parentBlock = parentBlock,
      slot = currentSlot,
      uncleHeaders = uncles,
      txHashes = hashes,
      proofOfLeadership = proofOfLeadership,
    )
    sig = signHeader(leaderSecKey, h)
  ok(initProposal(h, uncles, hashes.mapIt(txReference(it)), sig))

{.pop.}
