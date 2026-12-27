# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Spec: [Service Declaration Protocol v1.8.0](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-service-declaration-protocol.md)

{.push raises: [], gcsafe.}

import
  std/sets,
  ./util,
  ../[registry, state],
  ../../utxo_store,
  ../../../core/mantle/[operations, proofs]

export util, registry, state

proc validateSdpWithdraw(
    withdraw: WithdrawMessage,
    proof: ZkSigProof,
    txHash: ZkHash,
    utxos: UtxoStore,
    state: SdpState,
    epoch: EpochNumber,
    verifyZk: ZkSigVerifier,
): Result[DeclarationInfo, LedgerError] =
  let declareInfo = ?loadDeclaration(state, withdraw.declarationId)
  ?checkNotWithdrawn(declareInfo)
  ?checkNonce(declareInfo, withdraw.nonce)
  # `withdraw_at = epoch + 2` must fit in an EpochNumber.
  if epoch > high(EpochNumber) - SnapshotFinalizationDelay:
    return err(InvalidEpoch)
  let
    noteId = declareInfo.serviceNoteId
    serviceNote = getServiceNote(state, noteId).valueOr:
      return err(ServiceNoteNotFound)
  if withdraw.declarationId notin serviceNote:
    return err(DeclarationNotInServiceNote)
  let utxo = utxos.get(noteId).valueOr:
    return err(ServiceNoteNotFound)
  ?verifyZk(proof, txHash, [utxo.note.zkPublicKey, declareInfo.zkId])
  ok(declareInfo)

proc applySdpWithdraw*(
    registry: sink SdpRegistry,
    withdraw: WithdrawMessage,
    declaration: DeclarationInfo,
    epoch: EpochNumber,
): SdpRegistry =
  ## Mutation only; assumes validation passed.
  # The node is active until `withdraw_at - 1`. The snapshot for
  # `withdraw_at` is the first one without the node.
  var updated = declaration
  updated.nonce = withdraw.nonce
  updated.withdrawAt = Opt.some(epoch + SnapshotFinalizationDelay)
  registry.state = insertDeclaration(
    registry.state, withdraw.declarationId, updated,
  )
  registry

proc tryApplySdpWithdraw*(
    registry: sink SdpRegistry,
    withdraw: WithdrawMessage,
    proof: ZkSigProof,
    txHash: ZkHash,
    utxos: UtxoStore,
    epoch: EpochNumber,
    verifyZk: ZkSigVerifier,
): Result[SdpRegistry, LedgerError] =
  let declaration = ?validateSdpWithdraw(
    withdraw, proof, txHash, utxos, registry.state, epoch, verifyZk,
  )
  ok(applySdpWithdraw(registry, withdraw, declaration, epoch))

{.pop.}
