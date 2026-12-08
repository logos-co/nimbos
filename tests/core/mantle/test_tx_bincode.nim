# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to these terms.

{.push raises: [], gcsafe.}
{.used.}

import
  ../../testutil,
  bincode,
  ../../../logos_chain/core/mantle/tx_types

const allOpcodes = [
  OpTransfer,
  OpChannelInscribe,
  OpChannelDeposit,
  OpChannelWithdraw,
  OpChannelTransfer,
  OpSdpDeclare,
  OpSdpWithdraw,
  OpSdpActive,
  OpLeaderClaim,
  OpChannelConfig,
  OpClaimPowReward,
]

proc checkOpProofEqual(a, b: OpProof) =
  check a.kind == b.kind
  case a.kind
  of opfTransfer:
    check a.transferProof == b.transferProof
  of opfChannelInscribe:
    check a.ed25519SigProof == b.ed25519SigProof
  of opfChannelDeposit:
    check a.channelDepositProof == b.channelDepositProof
  of opfChannelWithdraw:
    check:
      a.channelWithdrawOpProof.signatures == b.channelWithdrawOpProof.signatures
      a.channelWithdrawOpProof.indexes == b.channelWithdrawOpProof.indexes
  of opfChannelTransfer:
    check:
      a.channelTransferOpProof.signatures == b.channelTransferOpProof.signatures
      a.channelTransferOpProof.indexes == b.channelTransferOpProof.indexes
  of opfSdpDeclare:
    check:
      a.declarationProof.zkSig == b.declarationProof.zkSig
      a.declarationProof.ed25519Sig == b.declarationProof.ed25519Sig
  of opfSdpWithdraw:
    check a.sdpWithdrawProof == b.sdpWithdrawProof
  of opfSdpActive:
    check a.sdpActiveProof == b.sdpActiveProof
  of opfLeaderClaim:
    check a.proofOfClaimProof == b.proofOfClaimProof
  of opfClaimPowReward:
    check a.claimPowRewardProof == b.claimPowRewardProof
  of opfChannelConfig:
    check:
      a.channelConfigOpProof.signatures == b.channelConfigOpProof.signatures
      a.channelConfigOpProof.indexes == b.channelConfigOpProof.indexes

proc checkOpEqual(a, b: Op) =
  check:
    a.opcode == b.opcode
    a.payload.kind == b.payload.kind
  case a.payload.kind
  of Transfer:
    check a.payload.transfer == b.payload.transfer
  of ChannelInscribe:
    check:
      a.payload.channelInscribe.channelId == b.payload.channelInscribe.channelId
      a.payload.channelInscribe.inscription == b.payload.channelInscribe.inscription
      a.payload.channelInscribe.parent == b.payload.channelInscribe.parent
      a.payload.channelInscribe.signer == b.payload.channelInscribe.signer
  of ChannelDeposit:
    check a.payload.channelDeposit == b.payload.channelDeposit
  of ChannelWithdraw:
    check a.payload.channelWithdraw == b.payload.channelWithdraw
  of ChannelTransfer:
    check a.payload.channelTransfer == b.payload.channelTransfer
  of SdpDeclare:
    check:
      a.payload.sdpDeclare.serviceType == b.payload.sdpDeclare.serviceType
      a.payload.sdpDeclare.locators == b.payload.sdpDeclare.locators
      a.payload.sdpDeclare.providerId == b.payload.sdpDeclare.providerId
      a.payload.sdpDeclare.zkId == b.payload.sdpDeclare.zkId
      a.payload.sdpDeclare.serviceNoteId == b.payload.sdpDeclare.serviceNoteId
  of SdpWithdraw:
    check a.payload.sdpWithdraw == b.payload.sdpWithdraw
  of SdpActive:
    check a.payload.sdpActive == b.payload.sdpActive
  of LeaderClaim:
    check a.payload.leaderClaim == b.payload.leaderClaim
  of ChannelConfig:
    check a.payload.channelConfig == b.payload.channelConfig
  of ClaimPowReward:
    check a.payload.claimPowReward == b.payload.claimPowReward

proc checkSignedMantleTxEqual(a, b: SignedMantleTx) =
  check:
    a.tx.ops.len == b.tx.ops.len
    a.opProofs.len == b.opProofs.len
  for i in 0 ..< a.tx.ops.len:
    checkOpEqual(a.tx.ops[i], b.tx.ops[i])
    checkOpProofEqual(a.opProofs[i], b.opProofs[i])

proc checkHashedSignedMantleTxEqual(a, b: HashedSignedMantleTx) =
  check a.hash == b.hash
  checkSignedMantleTxEqual(a.signedTx, b.signedTx)

func hashedTxWithAllOps(): HashedSignedMantleTx =
  var
    ops: seq[Op]
    proofs: seq[OpProof]
  for opcode in allOpcodes:
    ops.add defaultOpForOpcode(opcode).get
    proofs.add defaultOpProofForOpcode(opcode).get
  mkHashedTx(ops, proofs)

proc checkHashedSignedMantleTxRoundtrip(htx: HashedSignedMantleTx) {.raises: [BincodeError].} =
  let
    wire = encode(htx)
    back = decode(wire, HashedSignedMantleTx)
  checkHashedSignedMantleTxEqual(htx, back)

suite "core/mantle/tx_bincode":
  test "encode roundtrips decode (empty tx)":
    checkHashedSignedMantleTxRoundtrip(minimalHashedSignedTx())

  test "encode roundtrips decode (all op kinds)":
    checkHashedSignedMantleTxRoundtrip(hashedTxWithAllOps())

  test "decodeAt reads one prefixed tx inside a longer buffer":
    let htx = hashedTxWithAllOps()
    try:
      let wire = encode(htx)
      var buf = wire
      buf.add @[0xFF'u8]
      let (back, used) = decodeAt(buf, HashedSignedMantleTx, standard())
      check used == wire.len
      checkHashedSignedMantleTxEqual(htx, back)
    except BincodeError:
      fail getCurrentExceptionMsg()

  test "encode raises BincodeError on invalid tx structure":
    let badHtx = mkTransferTx([], [], opProofs = @[]) # Mismatch
    expect BincodeError:
      discard encode(badHtx)

  test "bincodeDecodeHashedSignedMantleTx invariant hash == mantleTxHash for all op kinds individually":
    for opcode in allOpcodes:
      let
        op = defaultOpForOpcode(opcode).get
        proof = defaultOpProofForOpcode(opcode).get
        htx = mkHashedTx(@[op], @[proof])
        wire = encode(htx)
        back = decode(wire, HashedSignedMantleTx)
      check back.hash == mantleTxHash(back.signedTx.tx).get
      checkHashedSignedMantleTxEqual(htx, back)

  test "decode rejects truncated or malformed HashedSignedMantleTx wire":
    let wire = encode(hashedTxWithAllOps())
    for cut in [1, 5, 10, wire.len div 2, wire.len - 1]:
      expect BincodeError:
        discard decode(wire[0 ..< cut], HashedSignedMantleTx)
    var corrupted = wire
    corrupted[0] = 0xFF'u8
    expect BincodeError:
      discard decode(corrupted, HashedSignedMantleTx)

  test "decode rejects HashedSignedMantleTx with ops but no proofs (gossip path)":
    let
      tx = MantleTx(ops: @[
        createTransferOp(TransferPayload(inputs: Inputs(noteIds: @[]), outputs: Outputs(notes: @[])))
      ])
      wireNoProofs = encodeMantleTx(tx).get
      bincodeWire = encode(wireNoProofs)
    expect BincodeError:
      discard bincodeDecodeHashedSignedMantleTx(wireNoProofs)
    expect BincodeError:
      discard decode(bincodeWire, HashedSignedMantleTx)

{.pop.}
