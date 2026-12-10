# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Uncle header selection for Bedrock block proposals.
## Spec: [Cryptarchia Protocol v1.2.5, Uncle Selection](https://github.com/logos-co/logos-lips/blob/663ae35d59d834784dd086cc5f14ec35e8dbecf5/docs/blockchain/raw/cryptarchia-v1-protocol.md#uncle-selection)

{.push raises: [], gcsafe.}

import
  std/[algorithm, sets],
  ../consensus/consensus_state,
  ../core/types,
  ../ledger/ledger,
  ./block_store

from ./block_validation import header, signature, uncleHeaders

type
  AncestorInfo = object
    id: BlockId
    slot: SlotNumber
    onChainChild: Opt[BlockId]

  UncleCandidate = object
    parentSlot: SlotNumber
    uncleSlot: SlotNumber
    id: BlockId
    signed: SignedHeader

func cmpUncleCandidate(a, b: UncleCandidate): int =
  ## Spec: [Cryptarchia Protocol v1.2.5, Uncle Selection](https://github.com/logos-co/logos-lips/blob/663ae35d59d834784dd086cc5f14ec35e8dbecf5/docs/blockchain/raw/cryptarchia-v1-protocol.md#uncle-selection):
  ## `ordered = sorted(uncle_candidates(B), key=lambda U: (sl_parent(U), sl_U, block_id(U)))`
  let cParent = cmp(a.parentSlot, b.parentSlot)
  if cParent != 0:
    return cParent
  let cSlot = cmp(a.uncleSlot, b.uncleSlot)
  if cSlot != 0:
    return cSlot
  cmpMem(unsafeAddr a.id[0], unsafeAddr b.id[0], sizeof(BlockId))

func collectWindowAncestors(
    consensus: ConsensusState,
    blockStore: BlockStore,
    ledger: Ledger[BlockId],
    parentBlock: BlockId,
    windowStart: SlotNumber,
): tuple[ancestors: seq[AncestorInfo], occupied: HashSet[SlotNumber]] =
  ## Walks canonical ancestors from `parentBlock` back to `windowStart`,
  ## recording all slots occupied by canonical blocks or their carried uncles.
  # Every candidate uncle U satisfies sl_U > sl_parent(U) >= windowStart. Any
  # ancestor older than windowStart (or behind LIB where its ledger state was
  # pruned) can neither parent a valid uncle nor occupy a slot > windowStart.
  var
    ancestors: seq[AncestorInfo]
    occupied: HashSet[SlotNumber]
    curId = parentBlock
    onChainChild = Opt.none(BlockId)

  while ledger.hasState(curId):
    let curSlot = consensus.slotOf(curId).valueOr:
      break
    if curSlot < windowStart:
      break
    occupied.incl(curSlot)
    let ancBlk = blockStore.getBlock(curId).valueOr:
      break
    for u in ancBlk.uncleHeaders.asSeq:
      occupied.incl(u.header.slot)
    ancestors.add(AncestorInfo(
      id: curId, slot: curSlot, onChainChild: onChainChild))
    onChainChild = Opt.some(curId)
    curId = consensus.parentOf(curId).valueOr:
      break
  (ancestors, occupied)

func collectUncleCandidates(
    consensus: ConsensusState,
    blockStore: BlockStore,
    ancestors: openArray[AncestorInfo],
    occupied: HashSet[SlotNumber],
    currentSlot: SlotNumber,
): seq[UncleCandidate] =
  ## Gathers off-chain fork children of `ancestors` strictly before `currentSlot`
  ## whose slots are not already occupied.
  var candidates: seq[UncleCandidate]
  for anc in ancestors:
    for child in consensus.unfinalizedChildrenOf(anc.id):
      if anc.onChainChild == Opt.some(child.id):
        continue
      if child.slot >= currentSlot or child.slot in occupied:
        continue
      let uBlk = blockStore.getBlock(child.id).valueOr:
        continue
      candidates.add(UncleCandidate(
        parentSlot: anc.slot,
        uncleSlot: child.slot,
        id: child.id,
        signed: SignedHeader(header: uBlk.header, signature: uBlk.signature),
      ))
  candidates

func selectUncles*(
    consensus: ConsensusState,
    blockStore: BlockStore,
    ledger: Ledger[BlockId],
    parentBlock: BlockId,
    currentSlot: SlotNumber,
): seq[SignedHeader] =
  ## Selects up to `MaxUncles` valid fork headers for a block at `currentSlot`
  ## extending `parentBlock`, ordered by `(sl_parent(U), sl_U, block_id(U))`.
  ## Spec: [Cryptarchia Protocol v1.2.5, Uncle Selection](https://github.com/logos-co/logos-lips/blob/663ae35d59d834784dd086cc5f14ec35e8dbecf5/docs/blockchain/raw/cryptarchia-v1-protocol.md#uncle-selection)
  if currentSlot == 0:
    return @[]

  let
    window = ledger.config.uncleWindowSlots
    windowStart = if currentSlot > window: currentSlot - window else: SlotNumber(0)

  var (ancestors, occupied) = collectWindowAncestors(
    consensus, blockStore, ledger, parentBlock, windowStart)
  var candidates = collectUncleCandidates(
    consensus, blockStore, ancestors, occupied, currentSlot)
  if candidates.len == 0:
    return @[]

  candidates.sort(cmpUncleCandidate)

  var selected = newSeqOfCap[SignedHeader](min(candidates.len, MaxUncles))
  for cand in candidates:
    if selected.len == MaxUncles:
      break
    if cand.uncleSlot in occupied:
      continue
    occupied.incl(cand.uncleSlot)
    selected.add(cand.signed)
  selected

{.pop.}
