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
  ../ledger/test_helpers

suite "consensus/clock":
  test "slotsForBlocks is ⌊blocks/f⌋ for every deployment":
    check:
      slotsForBlocks(5, Ratio(num: 1, den: 2)) == 10
      slotsForBlocks(2160, Ratio(num: 1, den: 30)) == 64800 # mainnet
      slotsForBlocks(30, Ratio(num: 1, den: 20)) == 600 # devnet
      slotsForBlocks(30, Ratio(num: 1, den: 10)) == 300 # standalone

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

  test "snapshots at epoch 0 violate the precondition":
    expect AssertionDefect:
      discard testEras().stakeDistributionSnapshot(0)
    expect AssertionDefect:
      discard testEras().nonceSnapshot(0)

{.pop.}
