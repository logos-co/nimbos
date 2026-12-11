# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  bincode,
  chronos/unittest2/asynctests,
  libp2p/stream/bufferstream,
  stew/byteutils as byteutils,
  ../../testutil,
  ../../../logos_chain/sync/[framing, types]

const testMaxLen = 8'u64

proc readFramed(
    inner: seq[byte]
): Future[Opt[seq[byte]]] {.async: (raises: [CancelledError]).} =
  ## Reads `inner`, framed with its true length, under `testMaxLen`.
  let conn = BufferStream.new()
  defer:
    await noCancel conn.close()
  try:
    await conn.pushData(addPrefixLengthToPayload(inner))
  except BincodeError, LPStreamError:
    raiseAssert getCurrentExceptionMsg()
  await readCryptarchiaPrefixedInner(conn, testMaxLen)

suite "sync/framing (u32 inner length prefix)":
  test "GetTip request wire frame is u32 inner length then bincode":
    let inner = try:
      encode(RequestMessage(kind: rmGetTip), cryptarchiaSyncBincodeConfig)
    except BincodeError:
      fail getCurrentExceptionMsg()
    check inner == @[1'u8, 0'u8, 0'u8, 0'u8]
    let lpBody = try:
      addPrefixLengthToPayload(inner)
    except BincodeError as exc:
      fail exc.msg
    check:
      byteutils.toHex(lpBody) == "0400000001000000"
      lpBody.len == 4 + inner.len
    let m = try:
      Opt.some(decode(
        lpBody.toOpenArray(4, lpBody.high), RequestMessage, cryptarchiaSyncBincodeConfig))
    except BincodeError as exc:
      fail exc.msg
    check m.get.kind == rmGetTip

  test "largest DownloadBlocksRequest encodes to MaxSyncRequestWireSize":
    let
      req = RequestMessage(
        kind: rmDownloadBlocksRequest,
        downloadBlocksRequest: DownloadBlocksRequest(
          knownBlocks: KnownBlocks(
            additionalBlocks: newSeq[BlockId](MaxKnownAdditionalBlocks))))
      inner = try:
        encode(req, cryptarchiaSyncBincodeConfig)
      except BincodeError as exc:
        fail exc.msg
    check uint64(inner.len) == MaxSyncRequestWireSize

  asyncTest "readCryptarchiaPrefixedInner rejects an inner length above maxLen":
    # The full payload follows the prefix, so only the length check returns none.
    check (await readFramed(newSeq[byte](int(testMaxLen) + 1))).isNone

  asyncTest "readCryptarchiaPrefixedInner accepts an inner length equal to maxLen":
    let inner = @[1'u8, 2, 3, 4, 5, 6, 7, 8]
    check (await readFramed(inner)) == Opt.some(inner)

{.pop.}
