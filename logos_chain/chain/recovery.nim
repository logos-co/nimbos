# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Start-up replay of the stored chain.

{.push raises: [], gcsafe.}

import
  chronicles,
  chronos,
  results,
  stew/byteutils,
  ../consensus/consensus_state,
  ../ledger/ledger,
  ./chain

logScope:
  topics = "recovery"

const ProgressInterval = 1000'u64

func acceptStoredLeaderProof(
    proof: ProofOfLeadership, public: LeaderPublic
): Result[bool, PolLoadError] =
  # The node verified this proof before it stored the block.
  ok(true)

func doesNotApply(id: BlockId, reason: string): string =
  "replay: the stored chain does not apply at block " & toHex(id) & ": " & reason

proc storedChainIds(
    db: ChainDb, tip, genesisId: BlockId): Result[seq[BlockId], string] =
  ## The ids of the stored chain from `tip` down to the block above genesis.
  template broken(id: BlockId, reason: string): string =
    "walk: the stored chain is broken at block " & toHex(id) & ": " & reason

  # The store is an input from outside the process. The height of the tip
  # bounds the walk, so summaries that make a loop cannot keep it going. For
  # the same reason the list is not allocated from the stored height.
  let tipSummary = db.summary(tip).valueOr:
    return err(broken(tip, error))
  var
    ids: seq[BlockId]
    curr = tip
  while curr != genesisId:
    if uint64(ids.len) == tipSummary.height:
      return err(broken(curr, "the walk is longer than the height of the tip"))
    let summary = db.summary(curr).valueOr:
      return err(broken(curr, error))
    ids.add(curr)
    curr = summary.parent
  if uint64(ids.len) != tipSummary.height:
    return err(broken(tip, "the walk reaches genesis below the height of the tip"))
  ok(ids)

proc restore*(
    chain: var Chain, stopRequested: proc(): bool {.gcsafe, raises: [].}
): Result[void, string] =
  ## Applies the stored chain from genesis to the stored tip and sets the
  ## stored LIB. `chain` is new, at genesis.
  let
    start = Moment.now()
    genesisId = chain.consensus.genesisId
    head = chain.db.head().valueOr:
      return err("head: the stored head is not readable: " & error)
  # The head leaves genesis with the first applied block and never goes back.
  # Thus this return cannot skip stored blocks.
  if head.tip == genesisId:
    return ok()

  let
    ids = ?chain.db.storedChainIds(head.tip, genesisId)
    tipHeight = uint64(ids.len)
    libHeight =
      if head.lib == genesisId:
        0'u64
      else:
        let index = ids.find(head.lib)
        if index < 0:
          return err(
            "head: the stored head is not consistent: the LIB " & toHex(head.lib) &
            " is not on the chain of the tip " & toHex(head.tip))
        tipHeight - uint64(index)

  var parent = genesisId
  for i in countdown(ids.high, 0):
    # One block can hold many transaction proofs, and a service manager kills
    # a process that does not stop in time. Thus the read is before each block.
    if stopRequested():
      return err("replay: stopped on request; the store is not changed")
    let
      height = tipHeight - uint64(i)
      id = ids[i]
    if height mod ProgressInterval == 0:
      info "Replay of the stored chain", height, tipHeight
    let
      blk = chain.db.getBlock(id).valueOr:
        return err("replay: the stored block " & toHex(id) & " is missing or not readable")
    # Finds a value under a wrong key, or damaged uncles or transactions: the
    # block id covers only the header, and the header commits to the body
    # through the body root. `tryApplyHeader` checks the slot order.
    if blockId(blk.header) != id or blk.header.parentBlock != parent or
        not blk.bodyMatchesHeader:
      return err(
        "replay: the stored block " & toHex(id) &
        " does not agree with its key or with its body root")
    let
      afterHeader = stateAfterHeader(
        blk.header, blk.uncleHeaders, chain.ledger, acceptStoredLeaderProof
      ).valueOr:
        return err(doesNotApply(id, $error))
      prepared = prepareBlockUpdate(blk, chain.ledger, afterHeader).valueOr:
        return err(doesNotApply(id, $error.ledgerError))
    if not chain.consensus.addHeaderAndTryUpdateTip(blk.header, id):
      return err(doesNotApply(id, "the block tree refuses the header"))
    chain.ledger.commitUpdate(id, prepared)
    # A live node keeps no state below the LIB, and keeps the state of the LIB.
    if height - 1 < libHeight:
      chain.ledger.pruneStateAt(parent)
    parent = id

  if chain.consensus.canonicalTip.id != head.tip:
    return err(
      "replay: the stored chain does not apply: the tip is " &
      toHex(chain.consensus.canonicalTip.id) & ", the stored tip is " & toHex(head.tip))
  if head.lib != genesisId:
    chain.consensus.restoreImmutable(head.lib)

  info "Restored the stored chain",
    tip = toHex(head.tip),
    lib = toHex(head.lib),
    blocks = tipHeight,
    duration = Moment.now() - start
  ok()

{.pop.}
