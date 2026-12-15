# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Common cryptographic wire types and little-endian / length-prefixed / fixed-size
## **byte** encoders and decoders shared across Bedrock (block ids, Ed25519
## wire, Groth16 bytes, Mantle wire, etc.).
## Spec: [Common Cryptographic Components v1.2.0](https://github.com/logos-co/logos-lips/blob/d788723992a805b395f377de6e6cf59859b47168/docs/blockchain/raw/common-cryptographic-components.md)
## Spec: [Bedrock v1.1 — Mantle Specification v1.19.0](https://github.com/logos-co/logos-lips/blob/bd1ca2c881ae94606d4ab23af1255fd922e85dd6/docs/blockchain/raw/bedrock-v1.1-mantle-specification.md)

{.push raises: [], gcsafe.}

import
  bincode,
  libp2p/crypto/ed25519/ed25519,
  stew/[assign2, byteutils, endians2, staticfor],
  stint,
  ../../zk/poseidon2/hasher           # FieldElement (+ re-exported poseidon2 symbols)

export hasher
# Plain `verify` accepts a small-order key or `R`, so it is not exported.
# Consensus code then gets only `verifyStrict`.
export
  ed25519.EdPublicKey, ed25519.EdPrivateKey, ed25519.EdSignature,
  ed25519.EdPublicKeySize, ed25519.EdSignatureSize,
  ed25519.toBytes, ed25519.sign,
  ed25519.`==`, ed25519.`$`

type
  Hash32* = array[32, byte]
  ## BN254 32-byte field element as returned by Poseidon2 sponge (LE); Mantle **``ZkHash``** wire.
  ZkHash* = Hash32

  ## Spec wire-sized Groth16 proof encoding:
  ## pi_a (32 bytes) || pi_b (64 bytes) || pi_c (32 bytes).
  ## This keeps only x-coordinates and is intended for transport/storage.
  ## TODO: implement/verify the exact compressed BN254 proof codec
  ## (point sign bits, infinity representation, and canonical byte order).
  CompressedGroth16Proof* = array[128, byte]
  ## Placeholder alias until zk proof encoding is finalized.
  ZkSignature* = CompressedGroth16Proof

  ZkPublicKey* = FieldElement
  ## ZK public key wire type (32-byte field element).
  Ed25519PublicKey* = EdPublicKey
  Ed25519Signature* = EdSignature

  DecodingError* {.pure.} = enum
    UnexpectedEnd
    TrailingBytes
    BufferExceeded
    InvalidFieldElement
    InvalidServiceType
    LocatorLengthExceeded
    InvalidLocator
    LocatorsCountExceeded
    UnsupportedOpcode
    UnknownActivityMetadataType
    OperationDataExceeded
    MultiSigIndicesNonIncreasing
    ProofCountMismatch
    MissingProofs

  EncodingError* {.pure.} = enum
    LengthExceeded
    MetadataLengthExceeded
    InscriptionLengthExceeded
    LocatorLengthExceeded
    InputsCountExceeded
    OutputsCountExceeded
    LocatorsCountExceeded
    KeysCountExceeded
    OpsCountExceeded
    MultiSigCountExceeded
    MultiSigSignaturesMismatch
    MultiSigIndicesNonIncreasing
    ProofCountMismatch
    ProofKindMismatch
    UnsupportedOpcode

deriveBincode(EdPublicKey)
deriveBincode(EdSignature)

const
  Bn254POrder* = UInt256.fromHex(
    "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001")
    ## The BN254 scalar field order `p`.
  CompressedGroth16ProofBytes* = 128
  DefaultCompressedGroth16Proof* = default(CompressedGroth16Proof)
  DefaultZkSignature* = DefaultCompressedGroth16Proof
  DefaultEd25519Signature* = default(Ed25519Signature)
  DefaultEd25519PublicKey* = default(Ed25519PublicKey)
  SmallOrderEd25519Encodings = [
    # Every point of order 1, 2, 4 or 8 in canonical form (y = 0, 1, p - 1
    # and the two order-8 values), plus the non-canonical y = p and y = p + 1.
    # The sign bit is cleared in all of them.
    hexToByteArray[32]("0000000000000000000000000000000000000000000000000000000000000000"),
    hexToByteArray[32]("0100000000000000000000000000000000000000000000000000000000000000"),
    hexToByteArray[32]("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    hexToByteArray[32]("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    hexToByteArray[32]("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hexToByteArray[32]("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hexToByteArray[32]("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
  ]
  DefaultFieldElement = default(FieldElement)

let
  KDF: FieldElement =
    # Domain separator for the zksign key-derivation primitive: literal bytes
    # "KDF" interpreted as a little-endian Fr (auto-padded to 32 bytes).
    frFromBytesLE([byte 'K', byte 'D', byte 'F']).get
  ZeroSecretKeyPublicKey*: ZkPublicKey =
    # PK derived from SK=0 via the zksign key-derivation primitive.
    # Used to right-pad caller-supplied pk lists shorter than 32 entries.
    Poseidon2Hasher.compress(KDF, DefaultFieldElement)

proc zkPublicKeyFromSecret*(sk: FieldElement): ZkPublicKey =
  ## Circuit-equivalent zksign key derivation: PK = Poseidon2.compress(KDF, sk).
  Poseidon2Hasher.compress(KDF, sk)

func encodeLe*[T: SomeUnsignedInt](value: T): array[sizeof(T), byte] =
  value.toBytesLE()

func encodeByte*(value: byte): byte =
  value

func encodeU32LeLenPrefixed*(data: openArray[byte]): Result[seq[byte], EncodingError] =
  ## ``UINT32`` length (LE) then payload (Inscription, DepositMetadata, …).
  if data.len > int(high(uint32)):
    return err(EncodingError.LengthExceeded)
  var res = @(encodeLe(uint32(data.len)))
  res.add(data)
  ok(res)

func encodeGroth16*(proof: CompressedGroth16Proof): CompressedGroth16Proof =
  ## Groth16 = 128BYTE (pi_a:32 || pi_b:64 || pi_c:32) — compressed on-wire layout.
  proof

func encodeFieldElement*(value: FieldElement): array[32, byte] =
  ## FieldElement = 32BYTE (BN254 scalar, little-endian).
  value.toBytes()

func cmpNumeric*(a, b: FieldElement): int =
  ## Ascending numeric order over the canonical encodings.
  # The encoding is little-endian, so the scan starts at the high byte.
  # A byte-wise scan from the low end would order the values wrongly.
  let
    aBytes = encodeFieldElement(a)
    bBytes = encodeFieldElement(b)
  for i in countdown(31, 0):
    if aBytes[i] != bBytes[i]:
      return cmp(aBytes[i], bBytes[i])
  0

func encodeHash32*(value: Hash32): Hash32 =
  ## Hash32 = 32BYTE.
  value

func isZero*(x: Hash32): bool =
  var
    tmp {.noinit.}: uint64
    tmp2 = 0'u64
  static: doAssert sizeof(x) mod sizeof(tmp) == 0
  staticFor i, 0 ..< sizeof(x) div sizeof(tmp):
    copyMem(addr tmp, addr x[i * sizeof(tmp)], sizeof(tmp))
    tmp2 = tmp2 or tmp
  tmp2 == 0

func encodeEd25519PublicKey*(value: Ed25519PublicKey): array[32, byte] =
  ## Ed25519 public key = 32BYTE.
  var buf: array[EdPublicKeySize, byte]
  let written = toBytes(value, buf)
  doAssert written == EdPublicKeySize, "failed to encode Ed25519 public key"
  buf

func isSmallOrder(encoding: openArray[byte]): bool =
  ## Returns true if `encoding` is a point of order 1, 2, 4 or 8.
  # The mask clears the sign bit, so each entry also covers its negation.
  var masked: array[32, byte]
  assign(masked, encoding)
  masked[31] = masked[31] and 0x7f'u8
  masked in SmallOrderEd25519Encodings

func verifyStrict*(
    signature: Ed25519Signature, message: openArray[byte], key: Ed25519PublicKey
): bool =
  ## Returns true if `signature` on `message` verifies strictly under `key`.
  # Anyone can sign under a small-order key. libp2p `verify` does not check
  # the order of `A` or `R`, so this check comes first.
  # libp2p also rejects `S = 0`, which the spec allows. With `A` and `R` not
  # small-order, `S = 0` needs a hash fixed point, so no real input differs.
  # libp2p also compares the `R` bytes, so it rejects a non-canonical `R`
  # (y >= p). The spec equation accepts it, but a signer needs the discrete
  # log of that `R` to make one.
  not key.data.isSmallOrder and
    not signature.data.toOpenArray(0, 31).isSmallOrder and
    signature.verify(message, key)

func ed25519PkToFrPair*(pk: Ed25519PublicKey): (FieldElement, FieldElement) =
  ## Split a 32-byte Ed25519 public key into two 16-byte halves, each as a
  ## BN254 field element. Used wherever a public key participates in a
  ## ZK public-input vector.
  let raw = encodeEd25519PublicKey(pk)
  (
    frFromBytesLE(raw.toOpenArray(0, 15)).get,
    frFromBytesLE(raw.toOpenArray(16, 31)).get,
  )

func encodeEd25519Signature*(value: Ed25519Signature): array[64, byte] =
  ## Ed25519 signature = 64BYTE.
  var buf: array[EdSignatureSize, byte]
  let written = toBytes(value, buf)
  doAssert written == EdSignatureSize, "failed to encode Ed25519 signature"
  buf

func encodeZkSignature*(value: ZkSignature): ZkSignature =
  ## ZkSignature = Groth16 (128-byte wire).
  encodeGroth16(value)

func encodeZkPublicKey*(value: ZkPublicKey): array[32, byte] =
  ## ZkPublicKey = FieldElement (32-byte).
  encodeFieldElement(value)

func ensureRemaining(data: openArray[byte], pos: int, need: int): Result[void, DecodingError] {.inline.} =
  if pos < 0 or pos + need > data.len:
    return err(DecodingError.UnexpectedEnd)
  ok()

func finishDecode*(data: openArray[byte], pos: int): Result[void, DecodingError] {.inline.} =
  if pos != data.len:
    return err(DecodingError.TrailingBytes)
  ok()

func readLe*[T: SomeEndianInt](data: openArray[byte], pos: var int): Result[T, DecodingError] =
  ?ensureRemaining(data, pos, sizeof(T))
  let res = fromBytesLE(T, data.toOpenArray(pos, pos + sizeof(T) - 1))
  pos += sizeof(T)
  ok(res)

func readByte*(data: openArray[byte], pos: var int): Result[byte, DecodingError] =
  ?ensureRemaining(data, pos, 1)
  let res = data[pos]
  pos += 1
  ok(res)

func readFixed*[N: static[int]](data: openArray[byte], pos: var int): Result[array[N, byte], DecodingError] =
  ?ensureRemaining(data, pos, N)
  var res: array[N, byte]
  assign(res, data.toOpenArray(pos, pos + N - 1))
  pos += N
  ok(res)

func readU32LeLenPrefixed*(data: openArray[byte], pos: var int): Result[seq[byte], DecodingError] =
  let ln = ?readLe[uint32](data, pos)
  if ln > uint32(data.len - pos):
    return err(DecodingError.BufferExceeded)
  let plen = int ln
  var res: seq[byte]
  if plen > 0:
    assign(res, data.toOpenArray(pos, pos + plen - 1))
    pos += plen
  ok(res)

func readU16LeLenPrefixed*(data: openArray[byte], pos: var int): Result[seq[byte], DecodingError] =
  let ln = ?readLe[uint16](data, pos)
  if ln > uint16(data.len - pos):
    return err(DecodingError.BufferExceeded)
  let plen = int ln
  var res: seq[byte]
  if plen > 0:
    assign(res, data.toOpenArray(pos, pos + plen - 1))
    pos += plen
  ok(res)

func decodeFieldElementAt*(data: openArray[byte], pos: var int): Result[FieldElement, DecodingError] =
  let
    raw = ?readFixed[32](data, pos)
    fe = frFromBytesLE(raw).valueOr:
      return err(DecodingError.InvalidFieldElement)
  ok(fe)

func decodeFieldElement*(data: openArray[byte]): Result[FieldElement, DecodingError] =
  var pos = 0
  let res = ?decodeFieldElementAt(data, pos)
  ?finishDecode(data, pos)
  ok(res)

func decodeU32LeLenPrefixed*(data: openArray[byte]): Result[seq[byte], DecodingError] =
  var pos = 0
  let res = ?readU32LeLenPrefixed(data, pos)
  ?finishDecode(data, pos)
  ok(res)

{.pop.}
