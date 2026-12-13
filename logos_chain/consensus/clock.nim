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

export results, EraSchedule, Ratio, SlotNumber, EpochNumber

type
  WallclockSeconds* = uint64

  WallclockFn* = proc(): WallclockSeconds {.gcsafe, raises: [].}
    ## Returns the current time in unix seconds.

  EpochSchedule* = object
    ## Epoch-phase multipliers over the base period ⌊k/f⌋ (mainnet 3/3/4).
    basePeriodLength*: uint64 ## ⌊k/f⌋
    stakeDistributionStabilization*: uint64
    nonceBuffer*: uint64
    nonceStabilization*: uint64

proc nowWallclockSeconds*(): WallclockSeconds =
  ## Returns current system time in wallclock seconds (non-negative unix timestamp).
  uint64(max(getTime().toUnix(), 0'i64))

func slotsForBlocks*(blocks: uint64, f: Ratio): uint64 =
  ## ⌊blocks/f⌋, the expected slots to produce `blocks` blocks at rate `f`.
  doAssert f.num > 0 and f.den > 0
  blocks * f.den div f.num

func blocksForSlots*(slots: uint64, f: Ratio): uint64 =
  ## ⌊slots·f⌋, the expected blocks in `slots` slots at rate `f`.
  # The first term counts the whole multiples of `f.den`. The second term
  # counts the remainder. This form is exact. The second product is below
  # 2^64, because both parts of `f` are `uint32`. The first product is at
  # most `slots`, because the era record rules make `f` less than 1.
  doAssert f.den > 0
  slots div f.den * f.num + slots mod f.den * f.num div f.den

func epochSchedule*(c: CryptarchiaParameters): EpochSchedule =
  ## The phase lengths of an epoch of the era of `c`.
  EpochSchedule(
    basePeriodLength: slotsForBlocks(uint64(c.securityParam), c.slotActivationCoeff),
    stakeDistributionStabilization: uint64(c.epochConfig[0]),
    nonceBuffer: uint64(c.epochConfig[1]),
    nonceStabilization: uint64(c.epochConfig[2]))

func epochSchedule*(eras: EraSchedule, epoch: EpochNumber): EpochSchedule =
  ## The phase lengths of `epoch`, from the record of its era.
  eras.parameters(eras.era_of_epoch(epoch)).cryptarchia.epochSchedule

func nonceContributionPeriod*(s: EpochSchedule): uint64 =
  ## Stake-distribution + buffer phases; also the TSI observation window.
  (s.stakeDistributionStabilization + s.nonceBuffer) * s.basePeriodLength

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
  eras.first_slot_of_epoch(epoch - 1).expect(
    "the epoch starts at or before the wallclock slot")

func nonceSnapshot*(eras: EraSchedule, epoch: EpochNumber): SlotNumber =
  ## Slot where the nonce of `epoch` freezes: the first slot after the first
  ## two phases of the previous epoch, with the phases of its era.
  doAssert epoch >= 1, "epoch-0 state is hardcoded at genesis"
  let previous = epoch - 1
  eras.slotInEpoch(
    previous, eras.epochSchedule(previous).nonceContributionPeriod)

{.pop.}
