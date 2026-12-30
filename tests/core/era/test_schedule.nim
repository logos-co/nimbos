# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/algorithm,
  unittest2,
  results,
  stew/byteutils,
  ../../../logos_chain/core/era/schedule,
  ./era_test_records

func timedRecord(
    phases: array[3, uint8], k: uint32, f: Ratio, slotLength: uint64
): EraParameters =
  var p = validRecord
  p.cryptarchia.epochConfig = phases
  p.cryptarchia.securityParam = k
  p.cryptarchia.slotActivationCoeff = f
  p.time.slotDurationInSeconds = slotLength
  p

const genesisId = default(Hash32)

suite "core/era/schedule":
  # Each `init` test fails when its check is missing.
  test "init rejects an empty schedule":
    check EraSchedule.init(newSeq[EraEntry](), genesisId, 0).error ==
      ScheduleError(kind: ScheduleErrorKind.NoEras)

  test "init rejects a first epoch of 1":
    check EraSchedule.init([(1'u32, validRecord)], genesisId, 0).error ==
      ScheduleError(kind: ScheduleErrorKind.FirstEpochNotZero)

  test "init rejects epochs that do not strictly increase":
    check EraSchedule.init(
        [(0'u32, validRecord), (3'u32, validRecord), (3'u32, validRecord)],
        genesisId, 0).error ==
      ScheduleError(kind: ScheduleErrorKind.EpochsNotIncreasing, era: 2)

  test "init rejects an invalid record and names its era and rule":
    var bad = validRecord
    bad.mempool.transactionTtlInSeconds = 0
    check EraSchedule.init(
        [(0'u32, validRecord), (3'u32, bad)], genesisId, 0).error ==
      ScheduleError(
        kind: ScheduleErrorKind.InvalidParameters, era: 1,
        parameter: Opt.some(ParameterError.ZeroMempoolTime))

  test "init rejects a first slot past uint64":
    # Era 0 has epochs of 3 × (4_294_967 × 1000 div 1) = 12_884_901_000
    # slots. Era 1 at epoch 4_294_967_295 starts at slot
    # 12_884_901_000 × 4_294_967_295 ≈ 5.5 × 10^19 > 2^64 − 1.
    let longEpochs = timedRecord([1'u8, 1, 1], 4_294_967, Ratio(num: 1, den: 1000), 1)
    check EraSchedule.init(
        [(0'u32, longEpochs), (4_294_967_295'u32, validRecord)], genesisId, 0).error ==
      ScheduleError(kind: ScheduleErrorKind.BoundaryOverflow, era: 1)

  test "init rejects a start time past uint64":
    # Era 1 starts one epoch after the start time 2^64 − 1.
    check EraSchedule.init(
        [(0'u32, validRecord), (1'u32, validRecord)], genesisId, high(uint64)).error ==
      ScheduleError(kind: ScheduleErrorKind.BoundaryOverflow, era: 1)

  test "first_slot_of_epoch gives none for a slot past uint64":
    # Epochs of 12_884_901_000 slots, as in the first-slot test above.
    let s = EraSchedule.init(
      [(0'u32, timedRecord([1'u8, 1, 1], 4_294_967, Ratio(num: 1, den: 1000), 1))],
      genesisId, 0).expect("valid schedule")
    check s.first_slot_of_epoch(high(EpochNumber)) == Opt.none(SlotNumber)

  # Fails on a wrong tag, width or order. The vectors come from the fork
  # digest formula of Bedrock Eras, run in Python with `hashlib.blake2b`.
  test "era_digest and fork_digest match the known digest vectors":
    let
      e0 = era_digest(0, [0x11'u8, 0x11, 0x11, 0x11])
      e1 = era_digest(7, [0x22'u8, 0x22, 0x22, 0x22])
    var ones: Hash32
    ones.fill(0x11)
    check:
      e0.toHex == "6e274dc467ddb28cc92006d1cc949913c3b6adf1fcf52a3951f12e005468e085"
      e1.toHex == "03a95afcc8e1f39a53f1d35cef5aed3b44f1dc4fe2029acc0d92c35d2bb0a728"
      fork_digest(genesisId, [e0]).toHex ==
        "624be61709aca6632bd65d1c2eda2ca0e3f5a27bd5851fcb5685ff5faf2cf244"
      fork_digest(genesisId, [e0, e1]).toHex ==
        "c9c4a350c6c6a900df04998294477a40bf10d5f85bffc782de139db202e26b57"
      fork_digest(ones, [e0]).toHex ==
        "ab0a3faffb1c6cdaeacd0ba2de92a1f61b7dc1d7414b170cf3ed5b5ce3fb693c"

  # Fails when the loop starts at the wrong era or stops early.
  test "accepts_fork_digest searches from era n down to era 0":
    let s = EraSchedule.init(
      [(0'u32, timedRecord([3'u8, 3, 4], 30, Ratio(num: 1, den: 20), 1)),
       (1'u32, timedRecord([3'u8, 3, 4], 30, Ratio(num: 1, den: 20), 2)),
       (2'u32, timedRecord([3'u8, 3, 4], 30, Ratio(num: 1, den: 20), 3))],
      genesisId, 0).get
    var unknown: Hash32
    unknown.fill(0xff)
    for n in 0 ..< s.len:
      check:
        s.accepts_fork_digest(2, s.fork_digest(n))
        not s.accepts_fork_digest(n, unknown)
    check not s.accepts_fork_digest(0, s.fork_digest(1))

  # Fails when a function uses the lengths of the wrong era.
  test "time functions use the lengths of the era that holds the input":
    # Hand computed. Epoch lengths 100, 50, 30 and 100 slots; slot lengths
    # 1, 2, 3 and 1 seconds. First slots 0, 300, 400 and 430. Start times
    # 1000, 1300, 1500 and 1590.
    let s = EraSchedule.init(
      [(0'u32, timedRecord([3'u8, 3, 4], 1, Ratio(num: 1, den: 10), 1)),
       (3'u32, timedRecord([3'u8, 3, 4], 1, Ratio(num: 1, den: 5), 2)),
       (5'u32, timedRecord([1'u8, 1, 1], 1, Ratio(num: 1, den: 10), 3)),
       (6'u32, timedRecord([3'u8, 3, 4], 1, Ratio(num: 1, den: 10), 1))],
      genesisId, 1000).get

    for (n, epochSlots, slotSeconds, firstSlot, startTime) in [
        (0, 100'u64, 1'u64, 0'u64, 1000'u64), (1, 50'u64, 2'u64, 300'u64, 1300'u64),
        (2, 30'u64, 3'u64, 400'u64, 1500'u64), (3, 100'u64, 1'u64, 430'u64, 1590'u64)]:
      check:
        s.epoch_length(n) == epochSlots
        s.slot_length(n) == slotSeconds
        s.first_slot_of_era(n) == firstSlot
        s.start_time_of_era(n) == startTime

    for (slot, era) in [
        (0'u64, 0), (299'u64, 0), (300'u64, 1), (399'u64, 1), (400'u64, 2),
        (429'u64, 2), (430'u64, 3)]:
      check s.era_of_slot(slot) == era

    for (slot, epoch) in [
        (0'u64, 0'u32), (99'u64, 0'u32), (100'u64, 1'u32), (299'u64, 2'u32),
        (300'u64, 3'u32), (349'u64, 3'u32), (350'u64, 4'u32), (399'u64, 4'u32),
        (400'u64, 5'u32), (429'u64, 5'u32), (430'u64, 6'u32), (529'u64, 6'u32),
        (530'u64, 7'u32)]:
      check s.epoch_of_slot(slot) == Opt.some(epoch)
    # (2^64 − 1 − 430) div 100 + 6 passes 2^32 − 1.
    check s.epoch_of_slot(high(uint64)) == Opt.none(EpochNumber)

    for (epoch, era) in [
        (0'u32, 0), (2'u32, 0), (3'u32, 1), (4'u32, 1), (5'u32, 2), (6'u32, 3),
        (7'u32, 3)]:
      check s.era_of_epoch(epoch) == era

    for (epoch, slot) in [
        (0'u32, 0'u64), (2'u32, 200'u64), (3'u32, 300'u64), (4'u32, 350'u64),
        (5'u32, 400'u64), (6'u32, 430'u64), (7'u32, 530'u64)]:
      check s.first_slot_of_epoch(epoch) == Opt.some(slot)

    check s.slot_of_time(999) == Opt.none(SlotNumber)
    for (t, slot) in [
        (1000'u64, 0'u64), (1001'u64, 1'u64), (1299'u64, 299'u64),
        (1300'u64, 300'u64), (1301'u64, 300'u64), (1302'u64, 301'u64),
        (1499'u64, 399'u64), (1500'u64, 400'u64), (1502'u64, 400'u64),
        (1503'u64, 401'u64), (1589'u64, 429'u64), (1590'u64, 430'u64),
        (1591'u64, 431'u64)]:
      check s.slot_of_time(t) == Opt.some(slot)

    check s.era_in_force(999) == Opt.none(int)
    for (t, era) in [
        (1000'u64, 0), (1299'u64, 0), (1300'u64, 1), (1499'u64, 1),
        (1500'u64, 2), (1589'u64, 2), (1590'u64, 3)]:
      check s.era_in_force(t) == Opt.some(era)

{.pop.}
