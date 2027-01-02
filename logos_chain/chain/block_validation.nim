# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Stateless structural checks of Bedrock block header and body. The stateful
## half (parent linkage, slot ordering, wallclock bound, leader proof verification
## called during `tryApplyHeader` in `ledger.nim`) is owned by the `Chain.tryApplyBlock`
## composition: ledger `prepareUpdate` plus `ConsensusState.addHeaderAndTryUpdateTip`.
## Spec: [Block Construction, Validation and Execution v1.3.0](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-v1.1-block-construction.md)

{.push raises: [], gcsafe.}

import
  std/sequtils,
  bincode,
  ../core/era/schedule,
  ../ledger/ledger,
  ../mempool
from ../core/mantle/tx_validation import
  StatelessLedgerError, ValidSignedMantleTx, ValidGenesisMantleTx,
  hasHeavyZkProof, validateMantleTxStateless, checkOperationData, hashed, tx,
  byteLen, AnyHashedSignedMantleTx
export StatelessLedgerError

from ../core/types import
  Block, BlockTxs, Proposal, body_root, ExpectedBedrockVersion,
  asSeq, len, header, BlockId, blockId,
  Header, UncleHeaders, encode,
  createGenesisHeader, verify_signature
from ../core/mantle/tx_hashing import
  HashedSignedMantleTx, byteLen, signedTx

type
  AdmittedBlock* = ref object
    ## A block that has successfully passed structural, body root,
    ## and header signature verifications (Tiers 0–2).
    ## Can only be produced via ``admitBlock`` (unverified txs)
    ## or ``admitProposal`` (pre-verified txs).
    header: Header
    signature: Ed25519Signature
    uncleHeaders: UncleHeaders
    case txsVerified: bool
    of false:
      txs: BlockTxs
    of true:
      validTxs: seq[ValidSignedMantleTx]

  ValidBlock* = ref object
    ## In-memory block structure holding verified header and transaction pointers.
    ## A block that has successfully passed all structural, admission,
    ## and stateless transaction verifications via ``validateStatelessTransactions``,
    ## or is constructed via ``createGenesisBlock``.
    header: Header
    signature: Ed25519Signature
    uncleHeaders: UncleHeaders
    txs: seq[ValidSignedMantleTx]

  ProposalValidationError* {.pure.} = enum
    InvalidHeader        ## a header rule that needs no chain state
    InvalidSignature
    UnresolvedReference  ## no local transaction for a reference
    BodyRootMismatch
    InvalidStructure     ## a count or byte bound over the resolved body

  BlockValidationErrorKind* {.pure.} = enum
    InvalidBlockStructure
    UnviableFork       # parent known; at or behind the immutable ancestor
    HeaderRejected
    TransactionsRejected
    StatelessTxRejected

  BlockValidationError* = object
    case kind*: BlockValidationErrorKind
    of BlockValidationErrorKind.HeaderRejected, BlockValidationErrorKind.TransactionsRejected:
      ledgerError*: LedgerError
    of BlockValidationErrorKind.StatelessTxRejected:
      statelessError*: StatelessLedgerError
    else:
      discard

template header*(b: AdmittedBlock): Header = b.header
template signature*(b: AdmittedBlock): Ed25519Signature = b.signature
template uncleHeaders*(b: AdmittedBlock): UncleHeaders = b.uncleHeaders

template header*(blk: ValidBlock): Header = blk.header
template signature*(blk: ValidBlock): Ed25519Signature = blk.signature
template uncleHeaders*(blk: ValidBlock): UncleHeaders = blk.uncleHeaders
template txs*(blk: ValidBlock): seq[ValidSignedMantleTx] = blk.txs

func txBytesLen[T: AnyHashedSignedMantleTx](txs: openArray[T]): int =
  var total = 0
  for i in 0 ..< txs.len:
    total += byteLen(txs[i])
  total

func bodyMatchesHeader*(blk: Block): bool =
  body_root(blk.uncleHeaders.asSeq, blk.txs.asSeq) == blk.header.bodyRoot

func headerRulesHold*(header: Header): bool =
  ## The header rules that need no chain state.
  if header.bedrockVersion != ExpectedBedrockVersion:
    return false

  # Stateless proxy of the "parent is in the block tree" rule.
  if header.slot > 0 and header.parentBlock.isZero:
    return false

  true

func validateHeader[T: AnyHashedSignedMantleTx](
    header: Header,
    signature: Ed25519Signature,
    uncleHeaders: UncleHeaders,
    txs: openArray[T],
): bool =
  if not headerRulesHold(header):
    return false

  # Only the commitment to the carried uncle list is checked here. The uncle
  # validity rules (Cryptarchia "Block Header Validation" step 10) live in
  # `uncle_validation.nim` and run against the parent chain.
  # `addBlock` checks `bodyMatchesHeader` before it queues a synced block, and
  # it is the only route into `tryApplyBlock`, so this body-root check repeats
  # that one. The signature check is not a repeat: a synced block gets it only
  # here. TODO: let `addBlock` produce the `AdmittedBlock`, as the gossip gate
  # does with `admitProposal`, and drop the repeat.
  let root = body_root(uncleHeaders.asSeq, txs)
  if root != header.bodyRoot:
    return false

  if not verify_signature(header, signature):
    return false

  true

func countsWithinLimits(
    uncleCount, txCount: int, limits: CryptarchiaParameters): bool =
  # `limits` is the record of the era of the slot of the block.
  uncleCount <= int(limits.maxUncles) and txCount <= int(limits.maxTransactions)

func signatureAndBytesWithinLimits[T: AnyHashedSignedMantleTx](
    signature: Ed25519Signature,
    txs: openArray[T],
    limits: CryptarchiaParameters,
): bool =
  if signature == DefaultEd25519Signature:
    return false

  # The spec bounds uncles by count only; `max_transactions_size` covers the
  # transactions.
  txBytesLen(txs) <= int(limits.maxTransactionsSize)

func validateBlockStructure[T: AnyHashedSignedMantleTx](
    signature: Ed25519Signature,
    uncleHeaders: UncleHeaders,
    txs: openArray[T],
    limits: CryptarchiaParameters,
): bool =
  countsWithinLimits(uncleHeaders.len, txs.len, limits) and
    signatureAndBytesWithinLimits(signature, txs, limits)

func validateStatelessBlock[T: AnyHashedSignedMantleTx](
    header: Header,
    signature: Ed25519Signature,
    uncleHeaders: UncleHeaders,
    txs: openArray[T],
    limits: CryptarchiaParameters,
): bool =
  validateBlockStructure(signature, uncleHeaders, txs, limits) and
    validateHeader(header, signature, uncleHeaders, txs)

func admitBlock*(
    blk: Block,
    eras: EraSchedule,
): Result[AdmittedBlock, BlockValidationError] =
  ## Multi-tier stateless block admission:
  ## Tier 0: Structural & size bounds (~1 µs)
  ## Tier 2a: Body root verification (~20 µs)
  ## Tier 2b: Header Ed25519 signature verification
  ##
  ## On successful validation, transitions Block into AdmittedBlock.
  if not validateStatelessBlock(
      blk.header, blk.signature, blk.uncleHeaders, blk.txs.asSeq,
      eras.parametersOfSlot(blk.header.slot).cryptarchia):
    return err(BlockValidationError(kind: BlockValidationErrorKind.InvalidBlockStructure))

  ok(AdmittedBlock(
    header: blk.header,
    signature: blk.signature,
    uncleHeaders: blk.uncleHeaders,
    txsVerified: false,
    txs: blk.txs,
  ))

func admitProposal*(
    proposal: Proposal,
    mempool: Mempool,
    eras: EraSchedule,
): Result[AdmittedBlock, ProposalValidationError] =
  ## Runs every proposal check that needs no chain state, with the
  ## transactions that the references resolve to in `mempool`.
  # Header bytes and the signature are checked before any mempool access.
  if not headerRulesHold(proposal.header):
    return err(ProposalValidationError.InvalidHeader)

  # Block Proposal Validation, step 1: "These checks precede any allocation
  # proportional to a count and any mempool lookup." The decoder bounds the
  # counts by the encoding only. Thus, the limits of the era apply here,
  # before the lookups and before the hash of the uncle headers. The decoder
  # allocates for a count up to the encoding bound before this check.
  # TODO(#312): read the slot from the first bytes and give the decoder the
  # limits of the era of that slot. Then the decoder refuses a count above
  # the limit before it allocates.
  let era = eras.era_of_slot(proposal.header.slot)
  template limits: CryptarchiaParameters = eras.parameters(era).cryptarchia
  if not countsWithinLimits(
      proposal.uncleHeaders.len, proposal.references.len, limits):
    return err(ProposalValidationError.InvalidStructure)

  if not verify_signature(proposal.header, proposal.signature):
    return err(ProposalValidationError.InvalidSignature)

  var validTxs = newSeqOfCap[ValidSignedMantleTx](proposal.references.len)
  for reference in proposal.references.asSeq:
    let vtx = mempool.resolve(reference).valueOr:
      return err(ProposalValidationError.UnresolvedReference)
    validTxs.add(vtx)

  # Only the body root binds the unsigned reference list to the signed header.
  if body_root(proposal.uncleHeaders.asSeq, validTxs) != proposal.header.bodyRoot:
    return err(ProposalValidationError.BodyRootMismatch)

  # The counts are already within the limits: each reference gave one
  # transaction.
  if not signatureAndBytesWithinLimits(proposal.signature, validTxs, limits):
    return err(ProposalValidationError.InvalidStructure)

  ok(AdmittedBlock(
    header: proposal.header,
    signature: proposal.signature,
    uncleHeaders: proposal.uncleHeaders,
    txsVerified: true,
    validTxs: move(validTxs),
  ))

proc validatePol*(
    blk: AdmittedBlock,
    ledger: Ledger[BlockId],
): Result[LedgerState, BlockValidationError] =
  ## Tier 3a: verifies the PoL of `blk` against its parent state and returns
  ## the state after the header.
  let parentState = ledger.state(blk.header.parentBlock).valueOr:
    return err(BlockValidationError(
      kind: BlockValidationErrorKind.HeaderRejected,
      ledgerError: LedgerError.ParentNotFound,
    ))

  var afterHeader = parentState.tryApplyHeader(
    blk.header.slot,
    blk.header.proofOfLeadership,
    blk.uncleHeaders.asSeq.mapIt(it.header.slot),
    ledger.config,
    ledger.leaderProofVerifier,
  ).valueOr:
    return err(BlockValidationError(
      kind: BlockValidationErrorKind.HeaderRejected,
      ledgerError: error,
    ))
  ok(move(afterHeader))

proc validateStatelessTransactions*(
    blk: AdmittedBlock,
    mempool: Mempool,
    eras: EraSchedule,
): Result[ValidBlock, BlockValidationError] =
  ## Tier 3b: stateless checks of the transactions of `blk`, light before heavy
  ## ZK.
  # Light (non-ZK) txs cost ~130 ns, heavy ZK txs (LeaderClaim Groth16 proofs)
  # ~1.13 ms. Txs already verified in the mempool skip the crypto checks.
  template validBlock(validTxs: untyped): untyped =
    ValidBlock(
      header: blk.header,
      signature: blk.signature,
      uncleHeaders: blk.uncleHeaders,
      txs: validTxs,
    )

  # The era of the slot of the block validates its transactions.
  let dataLimit =
    eras.parametersOfSlot(blk.header.slot).cryptarchia.maxOperationDataSize
  template rejected(cause: StatelessLedgerError): untyped =
    err(BlockValidationError(
      kind: BlockValidationErrorKind.StatelessTxRejected,
      statelessError: cause,
    ))
  # Eras, Era of Chain Data: the `MAX_OPERATION_DATA_SIZE` "is that of the era
  # that validates the transaction: the era of the slot of the block that
  # carries it". The mempool applied the limit of the era in force at
  # admission. Thus, a transaction from the mempool gets the limit of the
  # block here. Its other checks do not depend on the era.
  template checkKnown(vtx: ValidSignedMantleTx) =
    checkOperationData(vtx.tx, dataLimit).isOkOr:
      return rejected(error)

  # Each admitted block is applied one time (`processBlock`, `takeChildren`),
  # so the list moves out.
  if blk.txsVerified:
    for vtx in blk.validTxs:
      checkKnown(vtx)
    return ok(validBlock(move(blk.validTxs)))

  template txs: untyped = blk.txs.asSeq
  template validateTx(htx: HashedSignedMantleTx): untyped =
    validateMantleTxStateless(htx, dataLimit).valueOr:
      return rejected(error)

  var
    heavyIndices: seq[int]
    res = newSeq[ValidSignedMantleTx](txs.len)

  # Pass 1: Validate unverified light txs, record heavy ZK txs without running heavy verifications
  for i in 0 ..< txs.len:
    let
      htx = txs[i]
      known = mempool.getKnownValid(htx).valueOr:
        if htx.signedTx.hasHeavyZkProof():
          heavyIndices.add(i)
        else:
          res[i] = validateTx(htx)
        continue
    checkKnown(known)
    res[i] = known

  # Pass 2: Validate unverified heavy ZK txs (only if any exist)
  for i in heavyIndices:
    res[i] = validateTx(txs[i])

  ok(validBlock(move(res)))

proc prepareBlockUpdate*(
    blk: ValidBlock,
    ledger: Ledger[BlockId],
    headerState: LedgerState,
): Result[LedgerState, BlockValidationError] =
  ## Executes state transitions via `ledger.prepareUpdate` on a validated block.
  var prepared = ledger.prepareUpdate(
    blk.header.slot, blockId(blk.header), headerState, blk.txs
  ).valueOr:
    return err(BlockValidationError(
      kind: BlockValidationErrorKind.TransactionsRejected,
      ledgerError: error,
    ))

  ok(move(prepared))

func createGenesisBlock*(validGenesisTx: ValidGenesisMantleTx): ValidBlock =
  ## GENESIS_BLOCK = (GENESIS_HEADER, [GENESIS_MANTLE_TX]); the zero signature
  ## and the empty uncle list are implementation-defined, the spec sets neither.
  ValidBlock(
    header: createGenesisHeader(validGenesisTx),
    signature: DefaultEd25519Signature,
    uncleHeaders: default(UncleHeaders),
    txs: @[ValidSignedMantleTx(validGenesisTx)],
  )

# Custom ValidBlock codec:
# 1. Wire compatibility: `ValidBlock` contains `seq[ValidSignedMantleTx]`, which hold
#    precomputed transaction hashes in memory. Encoding emits only `vtx.signedTx`, producing
#    identical wire bytes to `Block`.
# 2. Typestate safety: `ValidBlock` is strictly an outgoing/verified representation and
#    must not provide a deserializer (`decode`), ensuring untrusted wire bytes always decode
#    into `Block` and pass full validation before becoming `ValidBlock`.
proc encode*(
    stream: OutputStreamHandle,
    blk: ValidBlock,
    config: BincodeConfig,
) {.raises: [BincodeError, IOError].} =
  encode(stream, blk.header, config)
  encode(stream, blk.signature, config)
  encode(stream, blk.uncleHeaders, config)
  encodeLength(stream, blk.txs.len.uint64, config)
  for vtx in blk.txs:
    encode(stream, vtx.hashed, config)

when defined(unittest) or defined(test):
  template validTxs*(b: AdmittedBlock): seq[ValidSignedMantleTx] = b.validTxs

  func createAdmittedBlockForTest*(blk: Block): AdmittedBlock {.inline.} =
    AdmittedBlock(
      header: blk.header,
      signature: blk.signature,
      uncleHeaders: blk.uncleHeaders,
      txsVerified: false,
      txs: blk.txs,
    )

  func createValidBlockForTest*(
      header: Header,
      signature: Ed25519Signature,
      uncleHeaders: UncleHeaders,
      txs: openArray[ValidSignedMantleTx],
  ): ValidBlock =
    ValidBlock(
      header: header,
      signature: signature,
      uncleHeaders: uncleHeaders,
      txs: @txs,
    )

{.pop.}
