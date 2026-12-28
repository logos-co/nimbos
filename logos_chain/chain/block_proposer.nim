# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## PoL lottery scan, witness assembly, proving, and block proposal construction.
## Spec:
## - [Proof of Leadership v1.1.1](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/cryptarchia-proof-of-leadership.md)
## - [Block Construction, Validation and Execution v1.3.0](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-v1.1-block-construction.md#proposal-construction)
## - [Anonymous Leaders Reward v1.1.0](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-anonymous-leaders-reward.md#voucher-creation-and-inclusion)

{.push raises: [], gcsafe.}

import
  bearssl/rand,
  chronos, chronicles,
  stew/byteutils,
  libp2p/crypto/ed25519/ed25519,
  ../core/types,
  ../ledger/[ledger, pol_verifier],
  ../zk/[pol_lottery, prover],
  ./[block_processor, proposal]

from libp2p/crypto/rng import newBearSslRng

logScope:
  topics = "block_proposer"

type
  LeaderKeyPair* = object
    sk*: FieldElement
    pk*: ZkPublicKey

proc toLeaderKeyPairs*(keys: openArray[FieldElement]): seq[LeaderKeyPair] =
  var pairs = newSeqOfCap[LeaderKeyPair](keys.len)
  for sk in keys:
    pairs.add(LeaderKeyPair(sk: sk, pk: zkPublicKeyFromSecret(sk)))
  pairs

proc tryProposeBlock*(
    bp: BlockProcessor,
    prover: Prover,
    rng: ref HmacDrbgContext,
    leaderKeys: seq[LeaderKeyPair],
    slot: SlotNumber,
): Future[Opt[Proposal]] {.async: (raises: [CancelledError]).} =
  ## Scan owned aged UTXOs for `slot`, prove the first winning note, and
  ## construct a signed `Proposal`. Aborts if `slot` rolls over or the
  ## canonical tip changes while proving.
  if leaderKeys.len == 0 or prover.isNil:
    return Opt.none(Proposal)

  let tipInfo = bp.consensus.canonicalTip
  if slot <= tipInfo.slot:
    return Opt.none(Proposal)

  let
    tipState = bp.ledger.state(tipInfo.id).valueOr:
      warn "Missing ledger state at canonical tip",
        slot, tipId = byteutils.toHex(tipInfo.id)
      return Opt.none(Proposal)
    advancedState = tipState.advanceEpochAndMarket(slot, bp.ledger.config).valueOr:
      debug "Cannot advance tip state to slot for proposal",
        slot, tipId = byteutils.toHex(tipInfo.id), err = $error
      return Opt.none(Proposal)
    activeEpoch = advancedState.epochs.activeEpoch
    agedUtxos = activeEpoch.agedUtxos
    latestUtxos = advancedState.cryptarchiaLedger.latestUtxos

  for noteId, entry in agedUtxos.utxos.pairs:
    for keyPair in leaderKeys:
      if entry.utxo.note.zkPublicKey != keyPair.pk:
        continue
      if noteId notin latestUtxos or not evalLottery(
          activeEpoch.nonce,
          uint64(slot),
          noteId,
          keyPair.sk,
          entry.utxo.note.value,
          activeEpoch.lottery0,
          activeEpoch.lottery1):
        break

      let
        edPair = EdKeyPair.random(newBearSslRng(rng))
        witnessInput = buildPolWitnessInput(
          agedUtxos,
          latestUtxos,
          activeEpoch.nonce,
          activeEpoch.lottery0,
          activeEpoch.lottery1,
          slot,
          entry.utxo,
          keyPair.sk,
          edPair.pubkey,
        ).valueOr:
          break
        proveOut = (await prover.prove(ProveInput(
          circuit: Circuit.Pol,
          polInput: witnessInput,
        ))).valueOr:
          warn "PoL proof generation failed",
            slot, noteId = byteutils.toHex(encodeFieldElement(noteId)), err = $error
          break

      if bp.currentWallclockSlot() != slot or bp.consensus.canonicalTip.id != tipInfo.id:
        debug "Aborting proposal after proving: slot rolled over or tip changed",
          slot, wallclockSlot = bp.currentWallclockSlot(),
          expectedTip = byteutils.toHex(tipInfo.id),
          currentTip = byteutils.toHex(bp.consensus.canonicalTip.id)
        return Opt.none(Proposal)

      var voucherRaw: array[32, byte]
      rng[].generate(voucherRaw)
      let
        voucher = frFromBytesLEModOrder(voucherRaw)
        voucherCm = rewardVoucher(voucher)
        entropy = nonceContribution(uint64(slot), noteId, keyPair.sk)
        polProof = ProofOfLeadership(
          proof: proveOut.proof,
          entropyContribution: encodeFieldElement(entropy),
          leaderKey: edPair.pubkey,
          leaderVoucher: encodeFieldElement(voucherCm),
        )
        proposal = bp.mempool.constructProposal(
          bp.consensus,
          bp.blockStore,
          bp.ledger,
          slot,
          tipInfo.id,
          polProof,
          edPair.seckey,
        ).valueOr:
          warn "Failed to construct proposal",
            slot, tipId = byteutils.toHex(tipInfo.id), err = $error
          return Opt.none(Proposal)

      return Opt.some(proposal)

  Opt.none(Proposal)

{.pop.}
