# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  bincode,
  chronicles,
  chronos,
  libp2p/stream/connection,
  stew/[assign2, endians2]

logScope:
  topics = "cryptarchia_sync"

const CryptarchiaSyncInnerLengthPrefixSize = 4

func addPrefixLengthToPayload*(inner: openArray[byte]): seq[byte] {.raises: [BincodeError].} =
  if inner.len.uint64 > uint64(uint32.high):
    raise newException(BincodeError, "cryptarchia sync LP inner length exceeds uint32")
  var framed = newSeqUninit[byte](CryptarchiaSyncInnerLengthPrefixSize + inner.len)
  assign(framed.toOpenArray(0, 3), inner.len.uint32.toBytesLE)
  if inner.len > 0:
    assign(framed.toOpenArray(4, framed.high), inner)
  framed

proc readCryptarchiaPrefixedInner*(
    conn: Connection, maxLen: uint64
): Future[Opt[seq[byte]]] {.async: (raises: [CancelledError]).} =
  ## Read LE ``uint32`` inner length, then exactly ``innerLen`` bytes.
  ## Returns none for an inner length above ``maxLen``.
  try:
    var lenPrefix = newSeqUninit[byte](CryptarchiaSyncInnerLengthPrefixSize)
    await conn.readExactly(addr lenPrefix[0], CryptarchiaSyncInnerLengthPrefixSize)
    let innerLen = uint32.fromBytesLE(lenPrefix.toOpenArray(
        0, CryptarchiaSyncInnerLengthPrefixSize - 1))
    # The peer sets the length, so the check runs before the allocation.
    if uint64(innerLen) > maxLen:
      debug "Sync wire frame too large", innerLen, maxLen
      return Opt.none(seq[byte])
    if innerLen == 0:
      Opt.some(newSeq[byte]())
    else:
      let n = int(innerLen)
      var inner = newSeqUninit[byte](n)
      await conn.readExactly(addr inner[0], n)
      debug "Sync wire read ok", innerBytes = inner.len
      Opt.some(inner)
  except LPStreamError as exc:
    debug "Sync wire read failed", exc = exc.msg
    Opt.none(seq[byte])

proc writeCryptarchiaFramed*(
    conn: Connection, framed: seq[byte]
) {.async: (raises: [LPStreamError, CancelledError]).} =
  ## Write a payload pre-framed via ``addPrefixLengthToPayload``.
  ## Use this when sending the same frame across multiple streams;
  ## use ``writeCryptarchiaPrefixedInner`` for single-stream writes.
  let framedLen = framed.len
  debug "Sync wire write", framedBytes = framedLen
  await conn.write(framed)
  debug "Sync wire write ok", framedBytes = framedLen

proc writeCryptarchiaPrefixedInner*(
    conn: Connection, inner: seq[byte]
) {.async: (raises: [BincodeError, LPStreamError, CancelledError]).} =
  ## Prepend LE ``uint32`` inner length, then write the framed payload on the stream.
  var framed = addPrefixLengthToPayload(inner)
  let framedLen = framed.len
  debug "Sync wire write", innerBytes = inner.len, framedBytes = framedLen
  await conn.write(move(framed))
  debug "Sync wire write ok", framedBytes = framedLen

{.pop.}
