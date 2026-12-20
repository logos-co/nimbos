# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Shared SDP operation types and helpers.

{.push raises: [], gcsafe.}

import
  ../state,
  ../../../core/crypto/types,
  ../../[types, zksig_verify]

export types, zksig_verify.ZkSigVerifier

func loadDeclaration*(
    state: SdpState, declarationId: DeclarationId,
): Result[DeclarationInfo, LedgerError] =
  let info = getDeclaration(state, declarationId).valueOr:
    return err(DeclarationNotFound)
  ok(info)

func checkNotWithdrawn*(info: DeclarationInfo): Result[void, LedgerError] =
  if info.withdrawAt.isSome:
    return err(AlreadyWithdrawn)
  ok()

func checkWithinWithdrawal*(
    info: DeclarationInfo, epoch: EpochNumber,
): Result[void, LedgerError] =
  ## Fails when the current epoch is past ``withdraw_at``.
  # The report for epoch `withdraw_at - 1` is due in epoch `withdraw_at`.
  # Thus a message included at `withdraw_at` passes.
  let withdrawAt = info.withdrawAt.valueOr:
    return ok()
  if withdrawAt < epoch:
    return err(AlreadyWithdrawn)
  ok()

func checkNonce*(
    info: DeclarationInfo, nonce: Nonce,
): Result[void, LedgerError] =
  ## Fails unless ``nonce`` is in the declaration's lifecycle and its
  ## sequence advances.
  if nonce.lifecycleEpoch != info.created or
      nonce.sequence <= info.nonce.sequence:
    return err(InvalidNonce)
  ok()

{.pop.}
