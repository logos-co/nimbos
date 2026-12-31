# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  unittest2,
  ../../logos_chain/consensus/clock,
  ../../logos_chain/core/era/schedule,
  ../core/era/era_test_records,
  ../ledger/test_helpers

suite "consensus/clock":
  test "nonce contribution period is the first two phases":
    check testEras().epochSchedule(0).nonceContributionPeriod == 60

  test "snapshot slots for epochs 1 and 2":
    let eras = testEras()
    check:
      eras.stakeDistributionSnapshot(1) == 0
      eras.stakeDistributionSnapshot(2) == 100
      eras.nonceSnapshot(1) == 60
      eras.nonceSnapshot(2) == 160

  # Fails when the phases do not come from the era of the previous epoch.
  test "the nonce snapshot uses the phases of the era of the previous epoch":
    let eras = twoEras()
    check:
      eras.nonceSnapshot(2) == 160 # epoch 1 is in era 0: phases 3/3/4
      eras.nonceSnapshot(3) == 220 # epoch 2 is in era 1: phases 1/1/8

  test "msUntilSlot aligns sub-second offsets and clamps past boundaries to zero":
    var era1 = validRecord
    era1.time.slotDurationInSeconds = 2
    let eras = EraSchedule.init(
      [(EpochNumber(0), validRecord), (EpochNumber(1), era1)],
      default(BlockId), 1000).expect("valid schedule")
    check:
      eras.msUntilSlot(999_850, 0) == 150 # pre-genesis sub-second wait
      eras.msUntilSlot(1_000_000, 0) == 0 # exact genesis boundary
      eras.msUntilSlot(1_005_850, 6) == 150 # 850ms into slot 5 -> 150ms to slot 6
      eras.msUntilSlot(1_005_999, 6) == 1 # sub-ms early wakeup -> 1ms remaining
      eras.msUntilSlot(1_006_050, 6) == 0 # crossed into slot 6 -> no sleep
      eras.msUntilSlot(7_001_500, 6001) == 500 # era 1 (2s slots from t=7000, slot 6000)

  test "snapshots at epoch 0 violate the precondition":
    expect AssertionDefect:
      discard testEras().stakeDistributionSnapshot(0)
    expect AssertionDefect:
      discard testEras().nonceSnapshot(0)

{.pop.}
