# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## GossipSub message validation and processor ingestion for proposals and transactions.

{.push raises: [], gcsafe.}

import
  chronicles,
  stew/byteutils,
  libp2p/peerid,
  libp2p/protocols/pubsub/pubsub,
  ../core/era/schedule,
  ./block_processor

logScope:
  topics = "gossip_processor"

proc processProposal*(
    bp: BlockProcessor, proposal: Proposal, src: PeerId
): ValidationResult =
  let
    id = blockId(proposal.header)
    idHex = toHex(id)

  # 1. Scalar slot checks (~2-20 ns)
  if proposal.header.slot <= bp.consensus.latestImmutable.slot:
    debug "GossipSub ignored proposal at or behind immutable slot",
      blockId = idHex, src
    return ValidationResult.Ignore

  let nowSlot = bp.currentWallclockSlot()
  if proposal.header.slot > nowSlot:
    debug "GossipSub ignored future proposal (clock skew)",
      blockId = idHex, blockSlot = proposal.header.slot, wallclockSlot = nowSlot, src
    return ValidationResult.Ignore

  # Only accepted copies are in flight, applied or buffered.
  if bp.checkDeduplication(id, proposal.signature).isErr:
    trace "GossipSub ignored duplicate proposal", blockId = idHex, src
    return ValidationResult.Ignore

  # A header that breaks these rules is invalid for each node, on any parent,
  # so the check runs before the topology check. `admitProposal` does the
  # check again, so that each admitted block has it.
  if not headerRulesHold(proposal.header):
    debug "GossipSub rejected proposal: invalid header", blockId = idHex, src
    return ValidationResult.Reject

  if bp.orphanPool.isRejected(id):
    debug "GossipSub ignored proposal: block was rejected",
      blockId = idHex, src
    return ValidationResult.Ignore

  if bp.orphanPool.isRejected(proposal.header.parentBlock):
    bp.orphanPool.reject(id)
    debug "GossipSub ignored proposal: parent was rejected",
      blockId = idHex, src
    return ValidationResult.Ignore

  # The topology check runs before admission, so a proposal that cannot be
  # applied costs no signature check.
  checkTopology(proposal.header, bp.consensus, bp.ledger).isOkOr:
    # A slot not after the parent slot is invalid for each node. An unviable
    # fork depends on the local view.
    if error.kind == BlockApplyErrorKind.InvalidStructure:
      debug "GossipSub rejected proposal: slot not after the parent slot",
        blockId = idHex, src
      return ValidationResult.Reject
    debug "GossipSub ignored proposal on an unviable fork", blockId = idHex, src
    return ValidationResult.Ignore

  # Mempool, Effects of Retirement: the node "runs `prune` before it ...
  # processes a block". For a proposal the processing starts here, before
  # `admitProposal` resolves the references.
  bp.mempool.prune(bp.wallclock())

  # The checks that need no chain state run here, so the verdict covers all
  # of them and apply does not read the mempool again.
  let admittedBlk = admitProposal(proposal, bp.mempool, bp.eras).valueOr:
    case error
    of ProposalValidationError.UnresolvedReference:
      debug "GossipSub cannot accept proposal: unresolved reference",
        blockId = idHex, src
      return ValidationResult.Ignore
    # A body root mismatch is a Reject: the lists are not signed, and a
    # missing transaction is an Ignore through `UnresolvedReference`. An
    # Ignore here lets a peer send changed copies at no cost. A prefix
    # collision can also fail here; the spec calls it infeasible.
    of ProposalValidationError.InvalidHeader,
        ProposalValidationError.InvalidSignature,
        ProposalValidationError.BodyRootMismatch,
        ProposalValidationError.InvalidStructure:
      debug "GossipSub rejected proposal",
        blockId = idHex, error = $error, src
      return ValidationResult.Reject

  discard bp.addProposalBlock(admittedBlk, id)

  debug "GossipSub accepted proposal into block queue",
    blockId = idHex, slot = proposal.header.slot, src
  ValidationResult.Accept

proc processTx*(
    bp: BlockProcessor, htx: HashedSignedMantleTx, src: PeerId
): ValidationResult =
  let
    txHashHex = toHex(htx.hash)
    now = bp.wallclock()
  # The era in force validates a transaction from gossip.
  template limits: CryptarchiaParameters =
    bp.eras.parametersInForce(now).cryptarchia

  # Transaction Admission: "if len(encoded) > MAX_BLOCK_SIZE: return
  # Reject(TransactionTooLarge)". The spec makes this check before it
  # decodes. The network layer decodes first. Thus, this is the first check
  # after the decode.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/mempool.md#transaction-admission
  if byteLen(htx) > int(limits.maxTransactionsSize):
    debug "GossipSub rejected mantle tx above max_transactions_size",
      txHash = txHashHex, src
    return ValidationResult.Reject

  # TODO(mempool): The spec admits a retired transaction again. This release
  # ignores it, because the pool does not record the cause of a retirement.
  # Without the cause, a gossip message can move an included transaction
  # back to the pending set. Change this when the pool retires transactions
  # for Inapplicability.
  if htx.hash in bp.mempool:
    trace "GossipSub ignored duplicate tx already in mempool",
      txHash = txHashHex, src
    return ValidationResult.Ignore

  let validTx = validateMantleTxStateless(
      htx, limits.maxOperationDataSize).valueOr:
    debug "GossipSub rejected invalid mantle tx",
      txHash = txHashHex, error = $error, src
    return ValidationResult.Reject

  # The slot comes from the same clock read as `now`. Slot 0 before genesis.
  if not bp.mempool.add(validTx, bp.eras.slot_of_time(now).get(0), now):
    trace "GossipSub ignored duplicate tx already in mempool",
      txHash = txHashHex, src
    return ValidationResult.Ignore

  ValidationResult.Accept

{.pop.}
