# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to these terms.

## Spec: [Cryptarchia Bootstrapping & Synchronization v1.0.2](https://github.com/logos-co/logos-lips/blob/663ae35d59d834784dd086cc5f14ec35e8dbecf5/docs/blockchain/raw/cryptarchia-v1-bootstr-sync.md#downloading-blocks)

{.push raises: [], gcsafe.}

import
  ../core/types,
  bincode
export types

const
  MaxRequestBlocks* = 128
    ## Maximum blocks served per ``DownloadBlocksRequest`` (DoS limit).
  MaxKnownAdditionalBlocks* = 5
    ## Maximum entries allowed in ``KnownBlocks.additionalBlocks``.
  MaxConnectedPeersPerDownload* = 4
    ## Maximum connected peers sampled per ``DownloadBlocksRequest`` (`N_conn`).
  MaxDiscoveredPeersPerDownload* = 4
    ## Maximum discovered peers sampled per ``DownloadBlocksRequest`` (`N_disc`).

type
  KnownBlocks* = object
    localTip*: BlockId
    latestImmutableBlock*: BlockId
    additionalBlocks*: seq[BlockId]

  DownloadBlocksRequest* = object
    targetBlock*: BlockId
    knownBlocks*: KnownBlocks

  SerializedBlock = seq[byte]
    ## Bincode-encoded ``Block`` bytes (``encode`` / ``decode``).

  BlocksUnavailableReasonKind* {.pure.} = enum
    burBlockNotFound = 0
    burStartBlockNotFound = 1
    burUnknown = 2

  BlocksUnavailableReason* = object
    case kind*: BlocksUnavailableReasonKind
    of burBlockNotFound:
      headerId*: BlockId
    of burStartBlockNotFound:
      discard
    of burUnknown:
      message*: string

  DownloadBlocksResponseKind* {.pure.} = enum
    dbrBlock = 0
    dbrNoMoreBlocks = 1
    dbrFailure = 2

  DownloadBlocksResponse* = object
    case kind*: DownloadBlocksResponseKind
    of dbrBlock:
      downloadedBlock*: SerializedBlock
    of dbrNoMoreBlocks:
      discard
    of dbrFailure:
      blocksUnavailableReason*: BlocksUnavailableReason

  RequestMessageKind* {.pure.} = enum
    rmDownloadBlocksRequest = 0
    rmGetTip = 1

  RequestMessage* = object
    case kind*: RequestMessageKind
    of rmDownloadBlocksRequest:
      downloadBlocksRequest*: DownloadBlocksRequest
    of rmGetTip:
      discard

  GetTipResponseKind* {.pure.} = enum
    gtrTip = 0
    gtrFailure = 1

  GetTipResponse* = object
    case kind*: GetTipResponseKind
    of gtrTip:
      tip*: BlockInfo
    of gtrFailure:
      failureMessage*: string

  IBDFailure* = object of CatchableError

const
  MaxSyncBlockWireSize = uint64(
    MaxBlockSize + (1 + MaxUncles) * SignedHeaderSize +
    (2 + MaxBlockTxs) * sizeof(uint64))
    ## Largest sync-wire block: a signed header, ``MaxUncles`` uncles, and the
    ## transactions, plus the uncle count, the tx count, and a u64 prefix per tx.

  MaxSyncRequestWireSize* = uint64(
    sizeof(uint32) + 3 * sizeof(BlockId) + sizeof(uint64) +
    MaxKnownAdditionalBlocks * sizeof(BlockId))
    ## Largest request: the variant tag, three block IDs, and the
    ## ``additionalBlocks`` length with ``MaxKnownAdditionalBlocks`` entries.

  MaxSyncResponseWireSize* =
    uint64(sizeof(uint32) + sizeof(uint64)) + MaxSyncBlockWireSize
    ## Largest response: a ``dbrBlock`` with the variant tag, the byte length,
    ## and the largest block.

  cryptarchiaSyncBincodeConfig* = BincodeConfig(
    byteOrder: LittleEndian,
    intSize: 8,
    sizeLimit: MaxSyncBlockWireSize,
  )

deriveBincode(KnownBlocks)
deriveBincode(DownloadBlocksRequest)
deriveBincode(BlocksUnavailableReason)
deriveBincode(DownloadBlocksResponse)
deriveBincode(RequestMessage)
deriveBincode(GetTipResponse)

{.pop.}
