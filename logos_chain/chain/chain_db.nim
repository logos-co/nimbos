# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Typed block storage over a byte-level key-value store.

{.push raises: [], gcsafe.}

import
  results,
  stew/assign2,
  ../core/types,
  ../db/kvstore,
  ./block_validation

const
  # The first byte of each key is a tag. It separates the record kinds.
  BlockTag = 0x01'u8
  BlockKeySize = 1 + sizeof(BlockId)

type
  ChainDb* = ref object
    ## Stored blocks, by block id.
    kv: KvStore

  ChainWrite* = object
    ## One atomic change set.
    batch: WriteBatch

template storageFailure(msg: string) =
  # The in-memory store cannot fail. The change that adds a disk store
  # decides how the node stops on a storage error.
  raiseAssert "chain db: storage error: " & msg

func blockKey(id: BlockId): array[BlockKeySize, byte] =
  var key {.noinit.}: array[BlockKeySize, byte]
  key[0] = BlockTag
  assign(key.toOpenArray(1, key.high), id)
  key

func init*(T: type ChainDb, kv: KvStore): T =
  T(kv: kv)

proc blockBytes*(db: ChainDb, id: BlockId): Opt[seq[byte]] =
  ## Stored bytes of the block `id`. They are equal to the sync wire bytes.
  db.kv.get(blockKey(id)).valueOr:
    storageFailure(error)

proc getBlock*(db: ChainDb, id: BlockId): Opt[ValidBlock] =
  ## The stored block `id`, or `none` when the store does not have it.
  decodeStoredBlock(?db.blockBytes(id))

proc putBlock*(w: var ChainWrite, id: BlockId, blk: ValidBlock) =
  ## Adds the write of the block `id` to the change set.
  w.batch.put(blockKey(id), encodeStoredBlock(blk))

func delBlock*(w: var ChainWrite, id: BlockId) =
  ## Adds the delete of the block `id` to the change set.
  w.batch.del(blockKey(id))

proc commit*(db: ChainDb, w: var ChainWrite) =
  ## Writes the change set to the store as one atomic batch. `w` is empty
  ## after the call.
  db.kv.write(w.batch).isOkOr:
    storageFailure(error)

{.pop.}
