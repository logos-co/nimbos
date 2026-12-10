# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import
  chronos/unittest2/asynctests,
  bearssl/rand,
  results,
  ../../logos_chain/chain/[block_processor, block_proposer, chain],
  ../../logos_chain/consensus/clock,
  ../../logos_chain/core/crypto/types as cryptoTypes,
  ../../logos_chain/ledger/[ledger, pol_verifier],
  ../../logos_chain/zk/pol_lottery,
  ../logos_chain/sync/helpers,
  ../zk/prover_helpers,
  ../testutil

from ../../logos_chain/core/era/schedule import epoch_length

proc setupProposerChain(
    verifier: LeaderProofVerifier,
): tuple[
    prover: Prover,
    chain: Chain,
    winningSlot: SlotNumber,
    keys: seq[LeaderKeyPair],
    rng: ref HmacDrbgContext,
] =
  installFixtureVks()
  var skBytes: array[32, byte]
  skBytes[0] = 7'u8 # arbitrary non-zero test scalar
  let
    sk = frFromBytesLE(skBytes).expect("valid scalar")
    pk = zkPublicKeyFromSecret(sk)
    validTx = testValidGenesisTx(outputs = [Note(value: 1_000_000, zkPublicKey: pk)])
    genesisBlk = createGenesisBlock(validTx)
    gid = blockId(genesisBlk.header)
    noteId = genesisNoteId(validTx, 0)
  var chain = initTestChain(genesisBlk, verifier = verifier)
  let
    activeEpoch = chain.ledger.state(gid).expect("genesis state").epochs.activeEpoch
    utxo = activeEpoch.agedUtxos.get(noteId).expect("genesis note in agedUtxos")
    epochEnd = chain.ledger.config.eras.epoch_length(0)
  var winningSlot = SlotNumber(0)
  for s in 2'u64 ..< epochEnd:
    if evalLottery(
        activeEpoch.nonce, s, noteId, sk, utxo.note.value,
        activeEpoch.lottery0, activeEpoch.lottery1):
      winningSlot = SlotNumber(s)
      break
  doAssert winningSlot > 0'u64, "no winning slot found in epoch 0"

  # Pin the chain clock to `winningSlot` (`testEras` starts at 0 with 1s slots)
  # so `currentWallclockSlot()` never rolls over while `prover.prove` runs.
  chain.wallclock = proc(): WallclockSeconds = WallclockSeconds(winningSlot)
  var prover: Prover
  {.cast(gcsafe).}:
    prover = testProver()
  (prover, chain, winningSlot, toLeaderKeyPairs([sk]), getTestHmacRng())

suite "chain/block_proposer":
  asyncTest "tryProposeBlock proves PoL, constructs proposal, and applies locally":
    let (prover, chain, winningSlot, keys, rng) =
      setupProposerChain(verifyLeaderProof)

    withProcessor(chain):
      let proposed = (await tryProposeBlock(
        bp, prover, rng, keys, winningSlot)).expect("winning slot proposes block")
      check:
        proposed.proposal.header.slot == winningSlot
        encodeFieldElement(rewardVoucher(proposed.voucher)) ==
          proposed.proposal.header.proofOfLeadership.leaderVoucher

      let
        id = blockId(proposed.proposal.header)
        admitted = admitProposal(proposed.proposal, bp.mempool).expect("admit")
        applyRes = await bp.addProposalBlock(admitted, id)
      check:
        applyRes.isOk
        bp.consensus.canonicalTip.id == id
        bp.consensus.canonicalTip.slot == winningSlot

  asyncTest "tryProposeBlock aborts when canonicalTip changes during proving":
    let (prover, chain, winningSlot, keys, rng) =
      setupProposerChain(mockVerifyLeaderProof)
    let competingBlk = childBlock(
      chain.genesisBlock.header,
      blockId(chain.genesisBlock.header),
      SlotNumber(1),
      [],
    )

    withProcessor(chain):
      let proposeFut = tryProposeBlock(bp, prover, rng, keys, winningSlot)
      # While `prover.prove` runs on the taskpool, advance the canonical tip.
      let competingRes = await bp.addBlock(competingBlk, blockId(competingBlk.header))
      check:
        competingRes.isOk
        not proposeFut.finished

      let proposed = await proposeFut
      check:
        proposed.isNone
        bp.consensus.canonicalTip.id == blockId(competingBlk.header)

{.pop.}
