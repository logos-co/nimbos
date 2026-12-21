# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Typed block storage over a byte-level key-value store.

{.push raises: [], gcsafe.}

import
  chronicles,
  results,
  stew/[assign2, endians2],
  ../core/types,
  ../db/kvstore,
  ./block_validation

logScope:
  topics = "chain_db"

const
  # The first byte of each key is a tag. It separates the record kinds.
  BlockTag = 0x01'u8
  SummaryTag = 0x02'u8
  MetaTag = 0x04'u8

func metaKey(name: static string): array[name.len + 1, byte] =
  var key: array[name.len + 1, byte]
  key[0] = MetaTag
  for i, c in name:
    key[i + 1] = byte(c)
  key

const
  # Raise this in the same change that changes a key, a value layout or the
  # stored block encoding. A node with a new value uses a new database file
  # and syncs from genesis.
  ChainDbVersion* = 1'u32
    ## Version of the store format. It is a part of the database file name.
  IdKeySize = 1 + sizeof(BlockId)
  # Summary value: parent, slot (u64 LE), height (u64 LE).
  SummarySlotAt = sizeof(BlockId)
  SummaryHeightAt = SummarySlotAt + sizeof(uint64)
  SummarySize = SummaryHeightAt + sizeof(uint64)
  # Head value: tip, LIB.
  HeadSize = 2 * sizeof(BlockId)
  GenesisKey = metaKey("genesis")
  HeadKey = metaKey("head")
  LastOnlineKey = metaKey("last_online")

type
  ChainDb* = ref object
    ## Stored blocks and their summaries by block id, the chain head and the
    ## last online time.
    kv: KvStore

  ChainWrite* = object
    ## One atomic change set.
    batch: WriteBatch

  ChainHead* = object
    tip*, lib*: BlockId

  BlockSummary* = object
    parent*: BlockId
    height*: BlockNumber

template storageFailure(msg: string) =
  # The ledger and the block tree are ahead of the disk when a write fails,
  # and they cannot go back. Thus the node stops at each storage error.
  fatal "Storage error, the node stops", err = msg
  quit(QuitFailure)

func idKey(tag: byte, id: BlockId): array[IdKeySize, byte] =
  var key {.noinit.}: array[IdKeySize, byte]
  key[0] = tag
  assign(key.toOpenArray(1, key.high), id)
  key

func headValue(tip, lib: BlockId): seq[byte] =
  var value = newSeqUninit[byte](HeadSize)
  assign(value.toOpenArray(0, sizeof(BlockId) - 1), tip)
  assign(value.toOpenArray(sizeof(BlockId), HeadSize - 1), lib)
  value

func summaryValue(parent: BlockId, slot: SlotNumber, height: BlockNumber): seq[byte] =
  var value = newSeqUninit[byte](SummarySize)
  assign(value.toOpenArray(0, SummarySlotAt - 1), parent)
  # No code reads the slot yet. It is in the layout because a layout change
  # costs each node one sync from genesis.
  assign(value.toOpenArray(SummarySlotAt, SummaryHeightAt - 1), slot.toBytesLE)
  assign(value.toOpenArray(SummaryHeightAt, SummarySize - 1), height.toBytesLE)
  value

proc open*(T: type ChainDb, kv: KvStore, genesisId: BlockId): Result[T, string] =
  ## A block store over `kv`. Fails when `kv` holds the chain of a different
  ## genesis block.
  let stored = (?kv.get(GenesisKey)).valueOr:
    # The store is new.
    var batch: WriteBatch
    batch.put(GenesisKey, @genesisId)
    batch.put(HeadKey, headValue(genesisId, genesisId))
    ?kv.write(batch)
    return ok(T(kv: kv))
  if stored != @genesisId:
    return err(
      "the store holds the chain of a different genesis block; remove the " &
      "database file to sync this chain from genesis")
  ok(T(kv: kv))

proc head*(db: ChainDb): Result[ChainHead, string] =
  ## The stored tip and LIB.
  # `open` always writes the head. Thus an absent head is damage.
  let value = (?db.kv.get(HeadKey)).valueOr:
    return err("the head is absent")
  if value.len != HeadSize:
    return err("the head has a wrong size")
  var head: ChainHead
  assign(head.tip, value.toOpenArray(0, sizeof(BlockId) - 1))
  assign(head.lib, value.toOpenArray(sizeof(BlockId), HeadSize - 1))
  ok(head)

proc summary*(db: ChainDb, id: BlockId): Result[BlockSummary, string] =
  ## The stored parent and height of the block `id`.
  let value = (?db.kv.get(idKey(SummaryTag, id))).valueOr:
    return err("the summary is absent")
  if value.len != SummarySize:
    return err("the summary has a wrong size")
  var summary = BlockSummary(
    height: uint64.fromBytesLE(value.toOpenArray(SummaryHeightAt, SummarySize - 1)))
  assign(summary.parent, value.toOpenArray(0, SummarySlotAt - 1))
  ok(summary)

proc lastOnline*(db: ChainDb): Opt[uint64] =
  ## The last stored time at which the node used the Online rule.
  # A record that is absent or not readable gives `none`, and the caller then
  # uses the Bootstrap rule. Thus a storage error does not stop the node here.
  let
    stored = db.kv.get(LastOnlineKey).valueOr:
      warn "Cannot read the last online time", err = error
      return Opt.none(uint64)
    value = ?stored
  if value.len != sizeof(uint64):
    return Opt.none(uint64)
  Opt.some(uint64.fromBytesLE(value))

proc blockBytes*(db: ChainDb, id: BlockId): Opt[seq[byte]] =
  ## Stored bytes of the block `id`. They are equal to the sync wire bytes.
  db.kv.get(idKey(BlockTag, id)).valueOr:
    storageFailure(error)

proc getBlock*(db: ChainDb, id: BlockId): Opt[ValidBlock] =
  ## The stored block `id`, or `none` when the store does not have it.
  decodeStoredBlock(?db.blockBytes(id))

proc putBlock*(
    w: var ChainWrite, id: BlockId, blk: ValidBlock, height: BlockNumber) =
  ## Adds the write of the block `id` and of its summary to the change set.
  w.batch.put(idKey(BlockTag, id), encodeStoredBlock(blk))
  w.batch.put(
    idKey(SummaryTag, id), summaryValue(blk.header.parentBlock, blk.header.slot, height))

func delBlock*(w: var ChainWrite, id: BlockId) =
  ## Adds the delete of the block `id` and of its summary to the change set.
  w.batch.del(idKey(BlockTag, id))
  w.batch.del(idKey(SummaryTag, id))

proc putLastOnline*(db: ChainDb, unixSeconds: uint64) =
  ## Writes the last online time in a batch of its own.
  var batch: WriteBatch
  batch.put(LastOnlineKey, @(unixSeconds.toBytesLE))
  db.kv.write(batch).isOkOr:
    storageFailure(error)

proc commit*(db: ChainDb, w: var ChainWrite, tip, lib: BlockId) =
  ## Writes the change set and the chain head as one atomic batch. `w` is
  ## empty after the call.
  w.batch.put(HeadKey, headValue(tip, lib))
  db.kv.write(w.batch).isOkOr:
    storageFailure(error)

{.pop.}
