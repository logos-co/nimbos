# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to these terms.

## Bedrock block proposal construction and transaction selection.
## Spec: [Block Construction, Validation and Execution v1.3.0](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-v1.1-block-construction.md)
## Spec: [Execution Market v1.2.0](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/execution-market.md)

# The links in this file are to Block Construction 1.3.0 and the documents
# of the same commit, the version that this code follows. Block Construction
# 1.6.0 removes `bedrock_version` and changes the header, and this code does
# not follow it yet: https://github.com/logos-co/nimbos/issues/316

{.push raises: [], gcsafe.}

import
  std/[sequtils, tables],
  chronicles,
  ../core/era/schedule,
  ../core/types,
  ../ledger/ledger,
  ../mempool

const
  TxMaturitySlots* = 3'u64
  MaxConsecutiveCandidateMisses = 10

proc selectProposalReferences*(
    m: Mempool,
    tipLedgerState: LedgerState,
    cfg: LedgerConfig,
    currentSlot: SlotNumber,
    verifyPoq: ProofOfQuotaVerifier = verifyProofOfQuota,
    maxTxs: int = MaxBlockTxs,
    maxBytes: int = MaxBlockSize,
): seq[Hash32] =
  ## Selects the hashes to reference, in block order, within the count,
  ## execution-gas and byte budgets.
  ## Spec: [Execution Market — Block Construction](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/execution-market.md#block-builder-mechanism-block-construction)
  var
    refs = newSeqOfCap[Hash32](maxTxs)
    workingLedger = tipLedgerState.advanceEpochAndMarket(currentSlot, cfg).valueOr:
      tipLedgerState
    cumulativeExecutionGas = Gas(0)
    cumulativeBytes = 0
    consecutiveMisses = 0
    toEvict: seq[Hash32]

  # The gas profile and `G_max` come from the era of the slot of the block.
  let
    epoch = workingLedger.epochs.activeEpoch.epoch
    era = cfg.eras.era_of_slot(currentSlot)
  template record: EraParameters = cfg.eras.parameters(era)

  for hash in m.queue:
    if refs.len >= maxTxs:
      break

    m.txs.withValue(hash, item):
      if currentSlot < item.addedAtSlot + TxMaturitySlots:
        # Immature transactions are skipped without counting toward consecutive candidate misses
        continue

      # Lazily compute and cache byteSize and execGas on first evaluation
      let
        txBytes = item.byteSize.valueOr:
          let sz = byteLen(item.tx)
          item.byteSize = Opt.some(sz)
          sz
        execGas = item.execGas.valueOr:
          let eg = txExecutionGas(item.tx, record.gasProfile).valueOr:
            continue
          item.execGas = Opt.some(eg)
          eg
        nextExecutionGas = cumulativeExecutionGas.checkedAdd(execGas).valueOr:
          continue

      if cumulativeBytes + txBytes > maxBytes or
          nextExecutionGas > record.executionMarket.maxGasPerBlock:
        inc consecutiveMisses
        if consecutiveMisses >= MaxConsecutiveCandidateMisses:
          break
        continue

      let (totalCost, _, _) = workingLedger.mandatory_fees(execGas, txBytes).valueOr:
        continue

      var candidate = workingLedger
      let balance = candidate.tryApplyTx(
          item.tx, epoch, currentSlot, cfg, verifyPoq).valueOr:
        if error == LedgerError.PermanentInvalidTxProof:
          toEvict.add(hash)
        continue

      if balance.covers(totalCost):
        refs.add(hash)
        cumulativeExecutionGas = nextExecutionGas
        cumulativeBytes += txBytes
        workingLedger = move(candidate)
        consecutiveMisses = 0

  for h in toEvict:
    warn "Evicting transaction with invalid cryptographic proof from mempool",
        txHash = h
    m.remove(h, moveToGrace = false)

  refs

proc constructProposal*(
    m: Mempool,
    tipLedgerState: LedgerState,
    cfg: LedgerConfig,
    currentSlot: SlotNumber,
    parentBlock: BlockId,
    proofOfLeadership: ProofOfLeadership,
    leaderSecKey: EdPrivateKey,
    verifyPoq: ProofOfQuotaVerifier = verifyProofOfQuota,
): Proposal =
  ## Full constructor from mempool: selects fee-paying transaction references from the
  ## mempool according to the execution market spec, constructs the header,
  ## signs it with the leader's private key, and produces the Proposal.
  # No uncle selection yet; the list stays empty.
  let
    hashes = m.selectProposalReferences(
      tipLedgerState, cfg, currentSlot, verifyPoq)
    h = initHeader(
      bedrockVersion = ExpectedBedrockVersion,
      parentBlock = parentBlock,
      slot = currentSlot,
      uncleHeaders = [],
      txHashes = hashes,
      proofOfLeadership = proofOfLeadership,
    )
    sig = signHeader(leaderSecKey, h)
  initProposal(h, [], hashes.mapIt(txReference(it)), sig)

{.pop.}
