# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## PoL lottery scan, witness assembly, proving, and block proposal construction.
## Spec:
## - [Proof of Leadership v1.1.1](https://github.com/logos-co/logos-lips/blob/663ae35d59d834784dd086cc5f14ec35e8dbecf5/docs/blockchain/raw/cryptarchia-proof-of-leadership.md)
## - [Block Construction, Validation and Execution v1.3.0](https://github.com/logos-co/logos-lips/blob/663ae35d59d834784dd086cc5f14ec35e8dbecf5/docs/blockchain/raw/bedrock-v1.1-block-construction.md#block-proposal-construction)
## - [Anonymous Leaders Reward v1.1.0](https://github.com/logos-co/logos-lips/blob/663ae35d59d834784dd086cc5f14ec35e8dbecf5/docs/blockchain/raw/bedrock-anonymous-leaders-reward.md#voucher-creation-and-inclusion)

{.push raises: [], gcsafe.}

import
  bearssl/rand,
  chronos, chronicles,
  stew/byteutils,
  libp2p/crypto/crypto as libp2pCrypto,
  libp2p/crypto/ed25519/ed25519,
  ../core/types,
  ../core/crypto/types as cryptoTypes,
  ../ledger/[ledger, pol_verifier],
  ../zk/[pol_lottery, prover],
  ./[block_processor, proposal]

logScope:
  topics = "block_proposer"

type
  LeaderKeyPair* = object
    sk*: FieldElement
    pk*: ZkPublicKey

  ProposedBlock* = object
    proposal*: Proposal
    voucher*: FieldElement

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
): Future[Opt[ProposedBlock]] {.async: (raises: [CancelledError]).} =
  ## Scan owned aged UTXOs for `slot`, prove the first winning note, and
  ## construct a signed `Proposal`. Aborts if `slot` rolls over or the
  ## canonical tip changes while proving.
  if leaderKeys.len == 0 or prover.isNil:
    return Opt.none(ProposedBlock)

  let tipInfo = bp.consensus.canonicalTip
  if slot <= tipInfo.slot:
    return Opt.none(ProposedBlock)

  let tipState = bp.ledger.state(tipInfo.id).valueOr:
    warn "Missing ledger state at canonical tip",
      slot, tipId = byteutils.toHex(tipInfo.id)
    return Opt.none(ProposedBlock)

  let advancedState = tipState.advanceEpochAndMarket(slot, bp.ledger.config).valueOr:
    debug "Cannot advance tip state to slot for proposal",
      slot, tipId = byteutils.toHex(tipInfo.id), err = $error
    return Opt.none(ProposedBlock)

  let
    activeEpoch = advancedState.epochs.activeEpoch
    agedUtxos = activeEpoch.agedUtxos
    latestUtxos = advancedState.cryptarchiaLedger.latestUtxos

  for noteId, entry in agedUtxos.utxos.pairs:
    for keyPair in leaderKeys:
      if entry.utxo.note.zkPublicKey != keyPair.pk:
        continue
      if not evalLottery(
          activeEpoch.nonce,
          uint64(slot),
          noteId,
          keyPair.sk,
          entry.utxo.note.value,
          activeEpoch.lottery0,
          activeEpoch.lottery1):
        continue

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
          # Note was spent or missing from latestUtxos; keep scanning.
          continue

      let proveRes = await prover.prove(ProveInput(
        circuit: Circuit.Pol,
        polInput: witnessInput,
      ))
      let proveOut = proveRes.valueOr:
        warn "PoL proof generation failed",
          slot, noteId = byteutils.toHex(encodeFieldElement(noteId)), err = $error
        continue

      if bp.currentWallclockSlot() != slot or bp.consensus.canonicalTip.id != tipInfo.id:
        debug "Aborting proposal after proving: slot rolled over or tip changed",
          slot, wallclockSlot = bp.currentWallclockSlot(),
          expectedTip = byteutils.toHex(tipInfo.id),
          currentTip = byteutils.toHex(bp.consensus.canonicalTip.id)
        return Opt.none(ProposedBlock)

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
          return Opt.none(ProposedBlock)

      return Opt.some(ProposedBlock(
        proposal: proposal,
        voucher: voucher,
      ))

  Opt.none(ProposedBlock)

{.pop.}
