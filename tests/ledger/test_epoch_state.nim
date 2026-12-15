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
  ../../logos_chain/core/era/parameters,
  ../../logos_chain/ledger/epoch_state,
  ./test_helpers

func withF(f: Ratio): CryptarchiaParameters =
  ## The cryptarchia section of the test record, with the coefficient `f`.
  var c = testEraRecord().cryptarchia
  c.slotActivationCoeff = f
  c

const mainnet = withF(Ratio(num: 1, den: 30))

suite "ledger/epoch_state":
  test "genesis ctor seeds nonce, root, stake and lottery":
    let state = genesisEpochState(0, fe(7), fe(9), 1000, mainnet).expect(
      "supported f")
    check:
      state.epoch == 0
      state.nonce == fe(7)
      state.agedUtxoRoot == fe(9)
      state.totalStake == 1000
      state.lottery0 != default(FieldElement)
      state.lottery1 != default(FieldElement)

  test "genesis ctor rejects an unsupported f":
    check genesisEpochState(
      0, fe(7), fe(9), 1000, withF(Ratio(num: 2, den: 30))).isErr

  test "nonce chain is deterministic and input-sensitive":
    let base = accumulateNonce(fe(1), fe(2), 5)
    check:
      base == accumulateNonce(fe(1), fe(2), 5)
      base != accumulateNonce(fe(1), fe(2), 6) # slot matters
      base != accumulateNonce(fe(1), fe(3), 5) # contribution matters
      base != accumulateNonce(fe(4), fe(2), 5) # previous nonce matters
      base != default(FieldElement)

  test "a ten-step chain differs from any prefix":
    var
      nonce = fe(0)
      seen: seq[FieldElement]
    for slot in 1'u64 .. 10'u64:
      nonce = accumulateNonce(nonce, fe(slot), slot)
      check nonce notin seen
      seen.add nonce

  test "chase-and-freeze against the nonce snapshot":
    # Epoch 2: nonce snapshot at slot 160, stake snapshot at slot 100.
    var state = genesisEpochState(0, fe(1), fe(1), 1000, mainnet).expect(
      "supported f")
    state.epoch = 2
    let
      chasedEarly = state.updateFromLedger(fe(11), fe(22), 99, testLedgerConfig.eras)
      chasedMid = state.updateFromLedger(fe(11), fe(22), 159, testLedgerConfig.eras)
      frozen = state.updateFromLedger(fe(11), fe(22), 160, testLedgerConfig.eras)
    check:
      chasedEarly.nonce == fe(11) # before both snapshots: chase both
      chasedEarly.agedUtxoRoot == fe(22)
      chasedMid.nonce == fe(11) # stake frozen, nonce still chasing
      chasedMid.agedUtxoRoot == fe(1)
      frozen.nonce == fe(1) # at/after the snapshot slot: both frozen
      frozen.agedUtxoRoot == fe(1)

  test "epoch 1 aged root never chases (snapshot is slot 0)":
    let state = genesisEpochState(1, fe(1), fe(9), 1000, mainnet).expect(
      "supported f")
    let updated = state.updateFromLedger(
      fe(11), fe(22), 5, testLedgerConfig.eras)
    check:
      updated.agedUtxoRoot == fe(9) # genesis root stays
      updated.nonce == fe(11) # nonce chases until slot 60

  test "recordBlock rolls the entropy through accumulateNonce":
    let
      t = genesisEpochTracker(fe(7), fe(9), 1000, testLedgerConfig).expect(
        "supported f")
      next = t.recordBlock(5, fe(3), [])
    check:
      next.nonce == accumulateNonce(t.nonce, fe(3), 5)
      next.blockDensity.density == 1
      next.lastAppliedSlot == 5

  test "advanceEpochs rejects a non-advancing slot":
    let t = genesisEpochTracker(fe(7), fe(9), 1000, testLedgerConfig).expect(
        "supported f").recordBlock(5, fe(3), [])
    check:
      t.advanceEpochs(5, fe(9), testLedgerConfig).error == InvalidSlot
      t.advanceEpochs(3, fe(9), testLedgerConfig).error == InvalidSlot

  # Fails when the check is missing: epoch `newEpoch + 1` then wraps to 0.
  test "advanceEpochs rejects a slot of the last epoch":
    # An epoch has 100 slots. Epoch 2^32 − 1 starts at slot 429_496_729_500.
    let t = genesisEpochTracker(fe(7), fe(9), 1000, testLedgerConfig).expect(
      "supported f")
    check t.advanceEpochs(429_496_729_500'u64, fe(9), testLedgerConfig).error ==
      InvalidSlot

  test "the previous nonce follows the rotation rule":
    # Epoch length 100, nonce snapshot at slot 60 of each epoch. The block at
    # 70 comes after the snapshot, so the nonce of epoch 1 stays n1 and the
    # running nonce is n2. Thus the last two checks expect different nonces.
    let
      g = fe(7)
      t1 = genesisEpochTracker(g, fe(9), 1000, testLedgerConfig).expect(
        "supported f").advanceEpochs(10, fe(9), testLedgerConfig).expect(
          "slot 10").recordBlock(10, fe(3), [])
      n1 = t1.nonce
      t2 = t1.advanceEpochs(70, fe(9), testLedgerConfig).expect(
        "slot 70").recordBlock(70, fe(4), [])
      n2 = t2.nonce
    check:
      n1 != g
      n2 != n1
      t2.advanceEpochs(105, fe(9), testLedgerConfig).expect(
        "epoch 1").previousNonce == g
      t2.advanceEpochs(205, fe(9), testLedgerConfig).expect(
        "epoch 2").previousNonce == n1
      t2.advanceEpochs(305, fe(9), testLedgerConfig).expect(
        "epoch 3").previousNonce == n2

  # Fails when the learning rate does not come from the era of the next
  # epoch.
  test "the inference after epoch 1 uses the learning rate of era 1":
    # f = 1/10 and the period of era 0 is 60 slots, so 6 blocks are expected.
    # Epoch 0 has 6 blocks, so the estimate stays 1000. Epoch 1 has 3 blocks.
    # With the learning rate 1/2 of epoch 2 the estimate is
    # 1000 · (60 + 10 · 3) / 120 = 750. The rate 1 of era 0 gives 500.
    var cfg = testLedgerConfig
    cfg.eras = twoEras()
    var t = genesisEpochTracker(fe(7), fe(9), 1000, cfg).expect("supported f")
    for slot in [10'u64, 20, 30, 40, 50, 55, 110, 120, 130]:
      t = t.advanceEpochs(slot, fe(9), cfg).expect("later slot").recordBlock(
        slot, fe(3), [])
    check:
      t.activeEpoch.totalStake == 1000
      t.advanceEpochs(200, fe(9), cfg).expect(
        "epoch 2").activeEpoch.totalStake == 750

{.pop.}
