# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/times,
  results,
  ../core/era/schedule

export EraSchedule, SlotNumber, EpochNumber

type
  WallclockSeconds* = uint64

  WallclockFn* = proc(): WallclockSeconds {.gcsafe, raises: [].}
    ## Returns the current time in unix seconds.

proc nowWallclockSeconds*(): WallclockSeconds =
  ## Returns current system time in wallclock seconds (non-negative unix timestamp).
  uint64(max(getTime().toUnix(), 0'i64))

proc nowWallclockMillis*(): uint64 =
  ## Current system time in non-negative unix milliseconds.
  let t = getTime()
  uint64(max(t.toUnix() * 1000 + t.nanosecond div 1_000_000, 0'i64))

func slotInEpoch*(
    eras: EraSchedule, epoch: EpochNumber, offset: uint64): SlotNumber =
  ## The slot `offset` slots after the first slot of `epoch`, for an offset
  ## less than the epoch length.
  # The callers give an epoch that starts at or before the wallclock slot,
  # and the wallclock slot is less than 2^63. With one era, an epoch E >= 1
  # starts at E times the epoch length, so that length is also less than
  # 2^63 and the sum fits. The checks stay, so that a bug stops the node and
  # does not give an incorrect slot.
  let start = eras.first_slot_of_epoch(epoch).expect(
    "the epoch starts at or before the wallclock slot")
  doAssert start <= high(SlotNumber) - offset,
    "the epoch starts at or before the wallclock slot"
  start + offset

func stakeDistributionSnapshot*(
    eras: EraSchedule, epoch: EpochNumber): SlotNumber =
  ## First slot of the previous epoch, where the eligible notes of `epoch`
  ## freeze.
  doAssert epoch >= 1, "epoch-0 state is hardcoded at genesis"
  eras.slotInEpoch(epoch - 1, 0)

func nonceSnapshot*(eras: EraSchedule, epoch: EpochNumber): SlotNumber =
  ## Slot where the nonce of `epoch` freezes: the first slot after the first
  ## two phases of the previous epoch, with the phases of its era.
  doAssert epoch >= 1, "epoch-0 state is hardcoded at genesis"
  let previous = epoch - 1
  eras.slotInEpoch(
    previous, eras.epochSchedule(previous).nonceContributionPeriod)

func msUntilSlot*(
    eras: EraSchedule, nowMs: uint64, targetSlot: SlotNumber): uint64 =
  ## Milliseconds from `nowMs` until `targetSlot` begins (`0` if already at or past).
  let
    n = eras.era_of_slot(targetSlot)
    targetSec = eras.start_time_of_era(n) +
      (targetSlot - eras.first_slot_of_era(n)) * eras.slot_length(n)
    targetMs = targetSec * 1000'u64
  if targetMs > nowMs: targetMs - nowMs else: 0'u64

{.pop.}
