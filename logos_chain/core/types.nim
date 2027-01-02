# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Bedrock block types aligned with Nomos block construction / validation / execution.
## Spec: [Block Construction, Validation and Execution v1.3.0](https://github.com/logos-co/logos-lips/blob/4deef612ce1ae1776167daf8779d4abae953201b/docs/blockchain/raw/bedrock-v1.1-block-construction.md)

{.push raises: [], gcsafe.}

import
  std/sequtils,
  results,
  stew/[assign2, bitops2],
  bincode,
  bincode/types as bincodeTypes,
  ./crypto/hashing,
  ./mantle/[tx_types, tx_hashing, tx_validation]

from ./era/parameters import CryptarchiaParameters

export
  hashing,
  tx_types,
  tx_hashing,
  results,
  bincodeTypes
export tx_validation except StatelessLedgerError

const
  # The largest counts that the encoding can hold: the uncle count is 1 byte
  # and the reference count is 2 bytes. They are not protocol limits. The
  # limits are `max_uncles` and `max_transactions` of the era record, and
  # validation applies them.
  MaxEncodedUncles* = 255
  MaxEncodedBlockTxs* = 65_535
  HeaderSize* = 297
  SignedHeaderSize* = HeaderSize + EdSignatureSize
  # Widths in bytes of the list counts, Block Construction 1.3.0 "Canonical
  # Encoding": `UncleCount = Byte`, `ReferenceCount = UINT16`.
  UncleCountWidth = 1
  ReferenceCountWidth = 2
  # The header and the signature hold no list. Any fixed width keeps their
  # integers at their own size.
  FixedIntWidth = 8

type
  ProofOfLeadershipProof = CompressedGroth16Proof

  ProofOfLeadership* = object
    # Declaration order IS the bincode wire order (the derive serializes
    # fields in order). The BLOCK_ID_V1 hash preimage uses a different,
    # spec-defined order — see `blockId`.
    proof*: ProofOfLeadershipProof
    entropyContribution*: ZkHash
    leaderKey*: Ed25519PublicKey
    leaderVoucher*: RewardVoucher

  BlockId* = Hash32
  
  Header* = object
    bedrockVersion*: uint8
    parentBlock*: BlockId
    slot*: SlotNumber
    bodyRoot*: Hash32
    proofOfLeadership*: ProofOfLeadership

  SignedHeader* = object
    header*: Header
    signature*: Ed25519Signature

  UncleHeaders* = BoundedSeq[SignedHeader, MaxEncodedUncles]
  BlockTxs* = BoundedSeq[HashedSignedMantleTx, MaxEncodedBlockTxs]
  References* = BoundedSeq[TxReference, MaxEncodedBlockTxs]

  Block* = object
    header*: Header
    signature*: Ed25519Signature
    uncleHeaders*: UncleHeaders
    txs*: BlockTxs

  # Encoded by its own `encode` / `decodeAt` (Block Construction 1.3.0
  # "Canonical Encoding"), never by the bincode derive: the two list counts
  # are narrower than the bincode default.
  Proposal* = object
    header*: Header
    uncleHeaders*: UncleHeaders
    references*: References
    signature*: Ed25519Signature

  BlockInfo* = object
    id*: BlockId
    slot*: SlotNumber
    height*: BlockNumber

const
  ExpectedBedrockVersion* = 1'u8
  GenesisBedrockVersion* = 1'u8
  DefaultHash32 = default(Hash32)
  DefaultBlockId* = default(BlockId)

deriveBincode(ProofOfLeadership)
deriveBincode(Header)
deriveBincode(SignedHeader)
deriveBincode(Block)
deriveBincode(BlockInfo)

template header*(blk: Block): Header = blk.header

func hashPair*(left, right: Hash32): Hash32 =
  var pairBytes: array[64, byte]
  assign(pairBytes.toOpenArray(0, 31), left)
  assign(pairBytes.toOpenArray(32, 63), right)
  blake2b256Hash(pairBytes)

func encodeHeader*(header: Header): array[HeaderSize, byte] =
  ## Canonical 297-byte header encoding.
  # Wire order: version ‖ parent ‖ slot ‖ body root ‖ proof ‖ entropy ‖
  # leader key ‖ voucher. The block ID preimage uses another order.
  var res: array[HeaderSize, byte]
  res[0] = header.bedrockVersion
  assign(res.toOpenArray(1, 32), header.parentBlock)
  assign(res.toOpenArray(33, 40), encodeLe(header.slot))
  assign(res.toOpenArray(41, 72), header.bodyRoot)
  assign(res.toOpenArray(73, 200), header.proofOfLeadership.proof)
  assign(res.toOpenArray(201, 232), header.proofOfLeadership.entropyContribution)
  assign(res.toOpenArray(233, 264),
    encodeEd25519PublicKey(header.proofOfLeadership.leaderKey))
  assign(res.toOpenArray(265, 296), header.proofOfLeadership.leaderVoucher)
  res

func signHeader*(key: EdPrivateKey, header: Header): Ed25519Signature =
  ## Leader signature over the canonical header encoding.
  key.sign(encodeHeader(header))

func verify_signature*(header: Header, signature: Ed25519Signature): bool =
  ## True if `signature` is the leader signature over the canonical header
  ## encoding, under the leader key that the header commits to.
  signature.verifyStrict(encodeHeader(header), header.proofOfLeadership.leaderKey)

func encodeSignedHeader*(signed: SignedHeader): array[SignedHeaderSize, byte] =
  ## Canonical 361-byte signed header encoding.
  var res: array[SignedHeaderSize, byte]
  assign(res.toOpenArray(0, HeaderSize - 1), encodeHeader(signed.header))
  assign(res.toOpenArray(HeaderSize, SignedHeaderSize - 1),
    encodeEd25519Signature(signed.signature))
  res

func sizeWithoutTransactions(c: CryptarchiaParameters): uint64 =
  # The header, the two counts, `max_uncles` uncle headers and the signature.
  # The named sizes are those of the encoding that this code has. Thus, a
  # change of the header changes the result.
  HeaderSize + UncleCountWidth + uint64(c.maxUncles) * SignedHeaderSize +
    ReferenceCountWidth + EdSignatureSize

func maxProposalSize*(c: CryptarchiaParameters): uint64 =
  ## The size in bytes of the largest proposal of an era with the limits `c`.
  # The largest result is below 2^33.
  sizeWithoutTransactions(c) +
    uint64(c.maxTransactions) * ReferencePrefixLength

func maxBlockSize*(c: CryptarchiaParameters): uint64 =
  ## The size in bytes of the largest block of an era with the limits `c`.
  # A block holds the transactions in the place of the references. The spec
  # at this version gives the fields of a block and no byte encoding. This
  # release uses the count widths of the proposal.
  sizeWithoutTransactions(c) + uint64(c.maxTransactionsSize)

func withCountWidth(config: BincodeConfig, width: int): BincodeConfig =
  # Keeps only the size limit of `config`.
  BincodeConfig(byteOrder: LittleEndian, intSize: width, sizeLimit: config.sizeLimit)

proc encode*(
    stream: OutputStreamHandle, value: Proposal, config: BincodeConfig = standard()
) {.raises: [BincodeError, IOError].} =
  ## Canonical proposal encoding; the caller bounds both lists.
  doAssert value.uncleHeaders.len <= MaxEncodedUncles and
    value.references.len <= MaxEncodedBlockTxs
  # The spec fixes the byte order and the count widths. `SignedHeader` and
  # `TxReference` hold no list, so a count width does not change their bytes.
  let fixed = config.withCountWidth(FixedIntWidth)
  encode(stream, value.header, fixed)
  encode(stream, value.uncleHeaders, config.withCountWidth(UncleCountWidth))
  encode(stream, value.references, config.withCountWidth(ReferenceCountWidth))
  encode(stream, value.signature, fixed)

func decodeAt*(
    data: openArray[byte],
    tParam: typedesc[Proposal],
    config: BincodeConfig = standard(),
    start: int = 0,
): (Proposal, int) {.raises: [BincodeError].} =
  ## Canonical proposal decoding. `admitProposal` applies the count limits of
  ## the era.
  let
    fixed = config.withCountWidth(FixedIntWidth)
    (header, headerLen) = decodeAt(data, typedesc[Header], fixed, start)
    unclesStart = start + headerLen
    (uncles, unclesLen) = decodeBoundedSeqAt(
      data, typedesc[SignedHeader], MaxEncodedUncles,
      config.withCountWidth(UncleCountWidth), unclesStart)
    referencesStart = unclesStart + unclesLen
    (references, referencesLen) = decodeBoundedSeqAt(
      data, typedesc[TxReference], MaxEncodedBlockTxs,
      config.withCountWidth(ReferenceCountWidth), referencesStart)
    signatureStart = referencesStart + referencesLen
    (signature, signatureLen) = decodeAt(
      data, typedesc[Ed25519Signature], fixed, signatureStart)
  (
    Proposal(
      header: header,
      uncleHeaders: UncleHeaders(uncles),
      references: References(references),
      signature: signature),
    signatureStart + signatureLen - start,
  )

func merkle_root*(hashes: openArray[Hash32]): Hash32 =
  ## Merkle root over the transaction hashes in block order.
  ## Spec: [Cryptarchia Protocol v1.2.4, Block Header Validation](https://github.com/logos-co/logos-lips/blob/4deef612ce1ae1776167daf8779d4abae953201b/docs/blockchain/raw/cryptarchia-v1-protocol.md#block-header-validation)
  # Leaves pad with zero hashes to the next power of two, not with a copy of
  # the last leaf; the empty list is the zero hash (step 4).
  doAssert hashes.len <= MaxEncodedBlockTxs,
    "hash count exceeds MaxEncodedBlockTxs (" & $MaxEncodedBlockTxs & "): " &
      $hashes.len

  if hashes.len == 0:
    return DefaultHash32
  if hashes.len == 1:
    return hashes[0]

  let paddedLen = nextPow2(hashes.len.uint64).int
  var level = newSeq[Hash32](paddedLen)
  copyMem(addr level[0], unsafeAddr hashes[0], hashes.len * sizeof(Hash32))

  var curLen = paddedLen
  while curLen > 1:
    let parentLen = curLen div 2
    for i in 0 ..< parentLen:
      level[i] = hashPair(level[2 * i], level[2 * i + 1])
    curLen = parentLen

  level[0]

func body_root*(uncles: openArray[SignedHeader], txRoot: Hash32): Hash32 =
  ## blake2b256("BODY_ROOT_V1" ‖ u8 uncle count ‖ 361-byte entries ‖ merkle root).
  ## Spec: [Cryptarchia Protocol v1.2.4, Block Header Validation](https://github.com/logos-co/logos-lips/blob/4deef612ce1ae1776167daf8779d4abae953201b/docs/blockchain/raw/cryptarchia-v1-protocol.md#block-header-validation)
  # Every input path bounds the count first (`validateBlockStructure`,
  # `initHeader`, `initProposal`, the `BoundedSeq` decoder). A longer list
  # here is a programming error, not input.
  doAssert uncles.len <= MaxEncodedUncles,
    "uncle count exceeds MaxEncodedUncles (" & $MaxEncodedUncles & "): " &
      $uncles.len
  var preimage = newSeqOfCap[byte](
    1 + uncles.len * SignedHeaderSize + sizeof(Hash32))
  preimage.add(uint8(uncles.len))
  for uncle in uncles:
    preimage.add(encodeSignedHeader(uncle))
  preimage.add(txRoot)
  blake2b256Hash("BODY_ROOT_V1", preimage)

func body_root*[T: AnyHashedSignedMantleTx](
    uncles: openArray[SignedHeader],
    txs: openArray[T],
): Hash32 =
  ## Body root over the uncle list and precalculated hashes of transactions.
  body_root(uncles, merkle_root(txs.mapIt(it.hash)))

func blockId*(header: Header): Hash32 =
  ## block_id(header) = hash(
  ##   b"BLOCK_ID_V1",
  ##   header.bedrock_version,
  ##   header.parent_block,
  ##   header.slot.to_bytes(8, byteorder="little"),
  ##   header.body_root,
  ##   header.proof_of_leadership.leader_voucher,
  ##   header.proof_of_leadership.entropy_contribution,
  ##   header.proof_of_leadership.proof.serialize(),
  ##   header.proof_of_leadership.leader_key.compressed(),
  ## )
  const
    DomainTag = "BLOCK_ID_V1"
    PreimageCap = DomainTag.len + sizeof(header.bedrockVersion) +
      sizeof(header.parentBlock) + sizeof(uint64) + sizeof(header.bodyRoot) +
      sizeof(header.proofOfLeadership.leaderVoucher) +
      sizeof(header.proofOfLeadership.entropyContribution) +
      sizeof(header.proofOfLeadership.proof) + EdPublicKeySize

  var preimage = newSeqOfCap[byte](PreimageCap)
  preimage.add(DomainTag.toOpenArrayByte(0, DomainTag.high))
  preimage.add(header.bedrockVersion)
  preimage.add(header.parentBlock)
  preimage.add(encodeLe(header.slot))
  preimage.add(header.bodyRoot)
  preimage.add(header.proofOfLeadership.leaderVoucher)
  preimage.add(header.proofOfLeadership.entropyContribution)
  ## Proof is kept in serialized wire representation.
  preimage.add(header.proofOfLeadership.proof)

  ## Leader key compressed form.
  var leaderKeyBytes: array[EdPublicKeySize, byte]
  let written = toBytes(header.proofOfLeadership.leaderKey, leaderKeyBytes)
  doAssert written == EdPublicKeySize, "failed to encode proposal leader key"
  preimage.add(leaderKeyBytes)

  blake2b256Hash(preimage)

func initHeader*(
    bedrockVersion: uint8,
    parentBlock: BlockId,
    slot: SlotNumber,
    uncleHeaders: openArray[SignedHeader],
    txHashes: openArray[Hash32],
    proofOfLeadership: ProofOfLeadership,
): Header =
  ## Canonical constructor over transaction hashes; used for proposal construction.
  doAssert uncleHeaders.len <= MaxEncodedUncles,
    "uncle count exceeds MaxEncodedUncles (" & $MaxEncodedUncles & "): " &
      $uncleHeaders.len
  doAssert txHashes.len <= MaxEncodedBlockTxs,
    "block tx count exceeds MaxEncodedBlockTxs (" & $MaxEncodedBlockTxs &
      "): " & $txHashes.len
  Header(
    bedrockVersion: bedrockVersion,
    parentBlock: parentBlock,
    slot: slot,
    bodyRoot: body_root(uncleHeaders, merkle_root(txHashes)),
    proofOfLeadership: proofOfLeadership,
  )

func initHeader*[T: AnyHashedSignedMantleTx](
    bedrockVersion: uint8,
    parentBlock: BlockId,
    slot: SlotNumber,
    uncleHeaders: openArray[SignedHeader],
    txs: openArray[T],
    proofOfLeadership: ProofOfLeadership,
): Header =
  ## Canonical constructor over verified transactions.
  doAssert uncleHeaders.len <= MaxEncodedUncles,
    "uncle count exceeds MaxEncodedUncles (" & $MaxEncodedUncles & "): " &
      $uncleHeaders.len
  doAssert txs.len <= MaxEncodedBlockTxs,
    "block tx count exceeds MaxEncodedBlockTxs (" & $MaxEncodedBlockTxs &
      "): " & $txs.len
  Header(
    bedrockVersion: bedrockVersion,
    parentBlock: parentBlock,
    slot: slot,
    bodyRoot: body_root(uncleHeaders, txs),
    proofOfLeadership: proofOfLeadership,
  )

func createGenesisHeader*(validGenesisTx: ValidGenesisMantleTx): Header =
  ## Genesis header: zero parent, slot 0, no uncles, default proof of leadership.
  initHeader(
    bedrockVersion = GenesisBedrockVersion,
    parentBlock = DefaultBlockId,
    slot = 0'u64,
    uncleHeaders = [],
    txs = [validGenesisTx],
    proofOfLeadership = ProofOfLeadership(
      leaderVoucher: default(RewardVoucher),
      entropyContribution: default(ZkHash),
      proof: DefaultCompressedGroth16Proof,
      leaderKey: DefaultEd25519PublicKey,
    ),
  )

func initProposal*(
    header: Header,
    uncleHeaders: openArray[SignedHeader],
    references: openArray[TxReference],
    signature: Ed25519Signature,
): Proposal =
  ## Canonical constructor; bounds the uncle count.
  doAssert uncleHeaders.len <= MaxEncodedUncles,
    "uncle count exceeds MaxEncodedUncles (" & $MaxEncodedUncles & "): " &
      $uncleHeaders.len
  doAssert references.len <= MaxEncodedBlockTxs,
    "reference count exceeds MaxEncodedBlockTxs (" & $MaxEncodedBlockTxs &
      "): " & $references.len
  Proposal(
    header: header, uncleHeaders: UncleHeaders(@uncleHeaders),
    references: References(@references), signature: signature)

{.pop.}
