# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Stateless and cryptographic transaction validation for Mantle transactions.
## Spec: [Bedrock v1.1 — Mantle Specification v1.19.0](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-v1.1-mantle-specification.md)

{.push raises: [], gcsafe.}

import
  std/[sequtils, sets],
  ./poc_verifier,
  ./primitives,
  ./operations,
  ./proofs,
  ./[tx_types, tx_hashing, tx_structural_validation]

export tx_structural_validation

type
  ValidSignedMantleTx* = object
    htx: HashedSignedMantleTx
    ## A ``SignedMantleTx`` that has successfully passed all stateless structural
    ## and cryptographic verifications via ``validateMantleTxStateless``.

  ValidGenesisMantleTx* = distinct ValidSignedMantleTx
    ## A ``ValidSignedMantleTx`` that passed every stateless genesis check in
    ## ``validateGenesisTxStateless``; only state checks remain.

  AnyHashedSignedMantleTx* =
    HashedSignedMantleTx | ValidSignedMantleTx | ValidGenesisMantleTx

export results

func hashed*(vtx: ValidSignedMantleTx): HashedSignedMantleTx {.inline.} =
  vtx.htx

template hashed*(gtx: ValidGenesisMantleTx): HashedSignedMantleTx =
  ValidSignedMantleTx(gtx).htx

template hash*(t: ValidSignedMantleTx | ValidGenesisMantleTx): Hash32 =
  hashed(t).hash

template tx*(t: ValidSignedMantleTx | ValidGenesisMantleTx): untyped = hashed(t).tx
template opProofs*(t: ValidSignedMantleTx | ValidGenesisMantleTx): untyped = hashed(t).opProofs

template byteLen*(t: ValidSignedMantleTx | ValidGenesisMantleTx): int =
  byteLen(hashed(t))

func hasHeavyZkProof*(tx: SignedMantleTx): bool {.inline.} =
  tx.opProofs.anyIt(it.kind == opfLeaderClaim)

proc validateMantleTxStateless*(
    htx: HashedSignedMantleTx,
    verifyProof: ProofOfClaimVerifier = verifyProofOfClaim,
): Result[ValidSignedMantleTx, StatelessLedgerError] =
  ## Stateless transaction validation staged strictly by ascending cost:
  ## Phase 1: Structural, bounds, and payload shape checks (~10 ns)
  ## Phase 2: Ed25519 signature checks (~0.7 ms)
  ## Phase 3: Groth16 zk-SNARK proof verification (~1.13 ms)
  template stx: untyped = htx.signedTx
  template txHash: untyped = htx.hash

  if stx.tx.ops.len > MantleMaxOps:
    return err(StatelessLedgerError.TooManyOps)
  if stx.tx.ops.len != stx.opProofs.len:
    return err(StatelessLedgerError.InvalidProof)

  var
    spentInputs: HashSet[NoteId]
    withdrawnInputs: HashSet[NoteId]
    # ServiceType has one variant (`bn`); track `(NoteId, ServiceType)` if a
    # second service is added, since SDP allows one note across distinct services.
    declaredNotes: HashSet[NoteId]
    hasSigCrypto = false
    hasHeavyZk = false

  template checkInputs(inputs: Inputs, tag: static OpPayloadTag): untyped =
    if inputs.noteIds.len == 0:
      return err(StatelessLedgerError.EmptyInputs)
    for id in inputs.noteIds:
      # ChannelWithdraw only unregisters `id` from `channelNotes` without
      # spending the UTXO, so a later Transfer or ChannelDeposit in the same tx
      # can consume it; ChannelWithdraw and ChannelTransfer require a
      # channel-owned note and conflict with `withdrawnInputs`.
      when tag == OpPayloadTag.ChannelWithdraw:
        if id in declaredNotes or id in spentInputs or
            withdrawnInputs.containsOrIncl(id):
          return err(StatelessLedgerError.NoteConflict)
      else:
        if id in declaredNotes or
            (tag == OpPayloadTag.ChannelTransfer and id in withdrawnInputs):
          return err(StatelessLedgerError.NoteConflict)
        if spentInputs.containsOrIncl(id):
          return err(StatelessLedgerError.DoubleSpend)

  # Phase 1: Structural, bounds, and payload shape checks
  for i in 0 ..< stx.tx.ops.len:
    template op: untyped = stx.tx.ops[i]
    template proof: untyped = stx.opProofs[i]

    ?checkOpShape(op, proof)

    case op.payload.kind
    of Transfer:
      template t: untyped = op.payload.transfer
      checkInputs(t.inputs, OpPayloadTag.Transfer)
      ?assert_valid_output(t.outputs.notes)

    of ChannelDeposit:
      # Mantle 1.17.0 bounds the deposit metadata in "Validate", before any
      # proof check. A deposit has no proof branch here, so an oversized
      # deposit would otherwise pass this function.
      template cd: untyped = op.payload.channelDeposit
      ?checkOperationData(cd.metadata)
      checkInputs(cd.inputs, OpPayloadTag.ChannelDeposit)

    of ChannelWithdraw:
      checkInputs(op.payload.channelWithdraw.inputs, OpPayloadTag.ChannelWithdraw)

    of ChannelTransfer:
      template ct: untyped = op.payload.channelTransfer
      checkInputs(ct.inputs, OpPayloadTag.ChannelTransfer)
      ?assert_valid_output(ct.outputs.notes)

    of ChannelConfig:
      template cfg: untyped = op.payload.channelConfig
      if cfg.keys.len == 0 or
          cfg.configurationThreshold == 0 or
          cfg.configurationThreshold.int > cfg.keys.len or
          cfg.transferThreshold == 0:
        return err(StatelessLedgerError.InvalidChannelConfig)

    of ChannelInscribe:
      ?checkOperationData(op.payload.channelInscribe.inscription)
      hasSigCrypto = true

    of SdpDeclare:
      template decl: untyped = op.payload.sdpDeclare
      ?validateLocators(decl)
      if decl.serviceNoteId in spentInputs or
          declaredNotes.containsOrIncl(decl.serviceNoteId):
        return err(StatelessLedgerError.NoteConflict)
      hasSigCrypto = true

    of SdpWithdraw, SdpActive, ClaimPowReward:
      # No stateless-only invariants. The ledger verifies the ZkSignature.
      discard

    of LeaderClaim:
      hasHeavyZk = true

  # Phase 2: Ed25519 signatures
  if hasSigCrypto:
    for i in 0 ..< stx.tx.ops.len:
      template op: untyped = stx.tx.ops[i]
      template proof: untyped = stx.opProofs[i]
      case op.payload.kind
      of ChannelInscribe:
        if not verifyStrict(proof.ed25519SigProof, txHash, op.payload.channelInscribe.signer):
          return err(StatelessLedgerError.InvalidProof)
      of SdpDeclare:
        if not verifyStrict(
            proof.declarationProof.ed25519Sig, txHash, op.payload.sdpDeclare.providerId):
          return err(StatelessLedgerError.InvalidProof)
      else:
        discard

  # Phase 3: Heavy Groth16 ZK proof verifications
  if hasHeavyZk:
    if verifyProof == nil:
      return err(StatelessLedgerError.VerifierNotInitialised)

    for i in 0 ..< stx.tx.ops.len:
      template op: untyped = stx.tx.ops[i]
      template proof: untyped = stx.opProofs[i]
      if op.payload.kind == LeaderClaim:
        template claim: untyped = op.payload.leaderClaim
        let
          public = proofOfClaimPublic(claim, claim.rewardsRoot, txHash)
          verified = verifyProof(proof.proofOfClaimProof, public).valueOr:
            return err(StatelessLedgerError.VerifierNotInitialised)
        if not verified:
          return err(StatelessLedgerError.InvalidProof)

  ok(ValidSignedMantleTx(htx: htx))

func validateGenesisTxStateless*(
    tx: SignedMantleTx
): Result[ValidGenesisMantleTx, StatelessLedgerError] =
  ## Stateless genesis checks; no proof is verified.
  ?validateGenesisTxStructural(tx)
  let htx = createGenesisHtx(tx).valueOr:
    return err(error.toStatelessLedgerError)
  ok(ValidGenesisMantleTx(ValidSignedMantleTx(htx: htx)))

when defined(unittest) or defined(test):
  func createValidTxForTest*(htx: HashedSignedMantleTx): ValidSignedMantleTx =
    ValidSignedMantleTx(htx: htx)

  func createValidGenesisTxForTest*(htx: HashedSignedMantleTx): ValidGenesisMantleTx =
    ValidGenesisMantleTx(ValidSignedMantleTx(htx: htx))

{.pop.}
