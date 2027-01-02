# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## The era schedule: era boundaries, time functions and fork digests.
## Spec: [Bedrock Eras 1.1.0](https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/bedrock-eras.md#era-boundaries)

{.push raises: [], gcsafe.}

import
  intops,
  nimcrypto/blake2,
  results,
  stew/endians2,
  ../mantle/primitives,
  ./parameters

from ../crypto/types import Hash32
from ../types import BlockId

export parameters, Hash32, BlockId

type
  Era = object
    firstEpoch: EpochNumber
    parameters: EraParameters
    epochSchedule: EpochSchedule
    epochLength: uint64
    firstSlot: SlotNumber
    startTime: uint64
    forkDigest: Hash32

  EraSchedule* = object
    eras: seq[Era]

  EraEntry* = tuple[firstEpoch: EpochNumber, parameters: EraParameters]

  ScheduleErrorKind* {.pure.} = enum
    NoEras
    FirstEpochNotZero
    EpochsNotIncreasing
    InvalidParameters
    BoundaryOverflow

  ScheduleError* = object
    kind*: ScheduleErrorKind
    era*: int
      ## The index of the entry that fails.
    parameter*: Opt[ParameterError]
      ## The failed rule, when `kind` is `InvalidParameters`.

const
  EraDigestTag = "ERA_DIGEST_V1"
  ForkDigestTag = "FORK_DIGEST_V1"

func checkedMulAdd(base, count, length: uint64): Opt[uint64] =
  ## `base + count × length`, or none when it does not fit `uint64`.
  let product = wideningMul(count, length)
  if product.hi != 0:
    return Opt.none(uint64)
  let sum = overflowingAdd(base, product.lo)
  if sum.didOverflow:
    return Opt.none(uint64)
  Opt.some(sum.res)

template last_era_from(s: EraSchedule, start: untyped, x: untyped): int =
  # Eras start in increasing order, so the last one that starts at or before
  # `x` holds `x`. The caller makes sure that era 0 starts at or before `x`.
  var n = s.eras.high
  while s.eras[n].start > x:
    dec n
  n

template taggedHash(tag: static string, ctx, body: untyped): Hash32 =
  # BLAKE2b-256 of `tag` and the parts that `body` gives to `ctx.update`. The
  # parts go to the hash one by one, with no copy into one buffer.
  block:
    var ctx {.noinit.}: Blake2bContext[256]
    ctx.init()
    ctx.update(tag.toOpenArrayByte(0, tag.high))
    body
    ctx.finish().data

func era_digest*(firstEpoch: EpochNumber, encodedRecord: openArray[byte]): Hash32 =
  ## The era digest of an era from its first epoch and its encoded record.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/bedrock-eras.md#fork-digest
  taggedHash(EraDigestTag, ctx):
    ctx.update(firstEpoch.toBytesLE)
    ctx.update(encodedRecord)

func fork_digest*(genesisId: BlockId, eraDigests: openArray[Hash32]): Hash32 =
  ## The fork digest of the last era of `eraDigests`.
  taggedHash(ForkDigestTag, ctx):
    ctx.update(genesisId)
    for eraDigest in eraDigests:
      ctx.update(eraDigest)

func init*(
    T: type EraSchedule,
    entries: openArray[EraEntry],
    genesisId: BlockId,
    startTime: uint64): Result[EraSchedule, ScheduleError] =
  ## Builds the schedule of `entries`, each a first epoch and its record.
  # Not checked here: the rules between eras, the uncle window bound, an era
  # that is longer than the transition period into it, and the three size
  # rules. The size rules are: the largest proposal is at most 65,535 bytes,
  # a reward claim fits the largest proposal and `max_transactions_size`,
  # and the largest block fits a sync message of at most 16 MiB.
  if entries.len == 0:
    return err(ScheduleError(kind: ScheduleErrorKind.NoEras))
  if entries[0].firstEpoch != 0:
    return err(ScheduleError(kind: ScheduleErrorKind.FirstEpochNotZero))
  for n in 1 ..< entries.len:
    if entries[n].firstEpoch <= entries[n - 1].firstEpoch:
      return err(ScheduleError(kind: ScheduleErrorKind.EpochsNotIncreasing, era: n))
  for n in 0 ..< entries.len:
    entries[n].parameters.validate().isOkOr:
      return err(ScheduleError(
        kind: ScheduleErrorKind.InvalidParameters, era: n,
        parameter: Opt.some(error)))

  var
    eras = newSeqOfCap[Era](entries.len)
    eraDigests = newSeqOfCap[Hash32](entries.len)
  # "Every era starts before slot 2^64", from lips PR #600:
  # https://github.com/logos-co/logos-lips/pull/600
  # No spec rule bounds the start time. This release also refuses an era
  # whose start time does not fit `uint64`.
  for n in 0 ..< entries.len:
    template entry: EraEntry = entries[n]
    let
      overflow = ScheduleError(kind: ScheduleErrorKind.BoundaryOverflow, era: n)
      epochSchedule = entry.parameters.cryptarchia.epochSchedule
      (firstSlot, eraStart) =
        if n == 0:
          (0'u64, startTime)
        else:
          template previous: Era = eras[n - 1]
          let
            slot = checkedMulAdd(
                previous.firstSlot, entry.firstEpoch - previous.firstEpoch,
                previous.epochLength).valueOr:
              return err(overflow)
            time = checkedMulAdd(
                previous.startTime, slot - previous.firstSlot,
                previous.parameters.time.slotDurationInSeconds).valueOr:
              return err(overflow)
          (slot, time)
    eraDigests.add(era_digest(entry.firstEpoch, entry.parameters.encode))
    eras.add(Era(
      firstEpoch: entry.firstEpoch,
      parameters: entry.parameters,
      epochSchedule: epochSchedule,
      epochLength: epochSchedule.epochLength,
      firstSlot: firstSlot,
      startTime: eraStart,
      forkDigest: fork_digest(genesisId, eraDigests)))
  ok(EraSchedule(eras: eras))

func len*(s: EraSchedule): int =
  ## The number of eras.
  s.eras.len

func fork_digest*(s: EraSchedule, n: int): Hash32 =
  s.eras[n].forkDigest

func parameters*(s: EraSchedule, n: int): lent EraParameters =
  ## The parameter record of era `n`.
  s.eras[n].parameters

func epoch_length*(s: EraSchedule, n: int): uint64 =
  ## The number of slots in an epoch of era `n`.
  s.eras[n].epochLength

func expectedBlocksPerEpoch*(s: EraSchedule, n: int): uint64 =
  ## `EXPECTED_BLOCKS_PER_EPOCH` of era `n`: the epoch length times `f`.
  blocksForSlots(
    s.eras[n].epochLength, s.eras[n].parameters.cryptarchia.slotActivationCoeff)

func slot_length*(s: EraSchedule, n: int): uint64 =
  ## The length of a slot of era `n`, in seconds.
  s.eras[n].parameters.time.slotDurationInSeconds

func first_slot_of_era*(s: EraSchedule, n: int): SlotNumber =
  s.eras[n].firstSlot

func start_time_of_era*(s: EraSchedule, n: int): uint64 =
  s.eras[n].startTime

func era_of_slot*(s: EraSchedule, slot: SlotNumber): int =
  s.last_era_from(firstSlot, slot)

func era_of_epoch*(s: EraSchedule, epoch: EpochNumber): int =
  s.last_era_from(firstEpoch, epoch)

func parametersOf*(s: EraSchedule, epoch: EpochNumber): lent EraParameters =
  ## The parameter record of the era of `epoch`.
  s.eras[s.era_of_epoch(epoch)].parameters

func parametersOfSlot*(s: EraSchedule, slot: SlotNumber): lent EraParameters =
  ## The parameter record of the era of `slot`.
  s.eras[s.era_of_slot(slot)].parameters

func epochSchedule*(s: EraSchedule, epoch: EpochNumber): EpochSchedule =
  ## The phase lengths of `epoch`, from the record of its era.
  s.eras[s.era_of_epoch(epoch)].epochSchedule

func epoch_of_slot*(s: EraSchedule, slot: SlotNumber): Opt[EpochNumber] =
  ## None when the epoch does not fit `EpochNumber`.
  # The spec gives no result for such a slot. This release refuses it.
  let n = s.era_of_slot(slot)
  template era: Era = s.eras[n]
  let epochs = (slot - era.firstSlot) div era.epochLength
  if epochs > uint64(high(EpochNumber) - era.firstEpoch):
    return Opt.none(EpochNumber)
  Opt.some(era.firstEpoch + EpochNumber(epochs))

func first_slot_of_epoch*(s: EraSchedule, epoch: EpochNumber): Opt[SlotNumber] =
  ## None when the slot does not fit `SlotNumber`.
  # Such an epoch does not exist, from lips PR #600:
  # https://github.com/logos-co/logos-lips/pull/600
  let n = s.era_of_epoch(epoch)
  template era: Era = s.eras[n]
  checkedMulAdd(era.firstSlot, epoch - era.firstEpoch, era.epochLength)

func slot_of_time*(s: EraSchedule, t: uint64): Opt[SlotNumber] =
  ## None before the start time of era 0.
  if t < s.eras[0].startTime:
    return Opt.none(SlotNumber)
  # The sum cannot overflow. The start time of an era is at least its first
  # slot, and a slot lasts at least 1 second.
  let n = s.last_era_from(startTime, t)
  template era: Era = s.eras[n]
  Opt.some(era.firstSlot +
    (t - era.startTime) div era.parameters.time.slotDurationInSeconds)

func era_in_force*(s: EraSchedule, t: uint64): Opt[int] =
  ## The era of the slot of time `t`. None before the start time of era 0.
  # The caller gives the clock time, so the function stays pure.
  let slot = ? s.slot_of_time(t)
  Opt.some(s.era_of_slot(slot))

func parametersInForce*(s: EraSchedule, t: uint64): lent EraParameters =
  ## The parameter record of the era in force at time `t`.
  # Before the start time of era 0 no era is in force. The node then reads
  # era 0.
  s.eras[s.era_in_force(t).get(0)].parameters

func refuses_earlier_transactions(s: EraSchedule, n: int): bool =
  # `validate` accepts only version 1, and a version-1 era after a version-1
  # era refuses nothing. So this is false for every schedule today.
  n > 0 and not (s.eras[n - 1].parameters.version == 1 and
      s.eras[n].parameters.version == 1)

func accepts_fork_digest*(s: EraSchedule, n: int, digest: Hash32): bool =
  ## Whether era `n` accepts a transaction that carries `digest`.
  # https://github.com/logos-co/logos-lips/blob/a35a3dca7bf1c7f134e3bbc8d2d057965c4bdb3d/docs/blockchain/raw/bedrock-eras.md#era-of-chain-data
  for era in countdown(n, 0):
    if digest == s.eras[era].forkDigest:
      return true
    if s.refuses_earlier_transactions(era):
      return false
  false

{.pop.}
