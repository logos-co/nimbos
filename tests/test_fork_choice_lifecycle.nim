# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  chronos/unittest2/asynctests,
  results,
  ./db/mem_kvstore,
  ./logos_chain/sync/helpers,
  ../logos_chain/conf,
  ../logos_chain/fork_choice_lifecycle,
  ../logos_chain/chain/block_processor,
  ../logos_chain/consensus/[clock, consensus_state]
import ./testutil except fail

suite "fork_choice_lifecycle":
  test "restart selects startup rule from the last online time, grace period, and stored LIB":
    const
      # The lifecycle reads this one fixed time, so the result does not change
      # with the real time. Case 5 stores the time `nowUnix - graceSecs - 10`,
      # which is 2000 - 1200 - 10 = 790. The value must be more than 1210, or
      # the unsigned subtraction wraps. 2000 is a round value above that
      # minimum.
      nowUnix = 2000'u64
      graceSecs = uint64(OfflineGracePeriodDuration.seconds)
    let
      genesisBlk = testGenesisBlock()
      gid = blockId(genesisBlk.header)
      b1 = childBlock(genesisBlk.header, gid, SlotNumber(1), [])
      id1 = blockId(b1.header)
      b2 = childBlock(b1.header, id1, SlotNumber(2), [])
      clock: WallclockFn = proc(): WallclockSeconds = nowUnix

    proc restart(
        blocks: openArray[Block], lastOnline: Opt[uint64]): BlockProcessor =
      # A node that applied `blocks` with the Online rule, stopped, and did
      # the start-up replay on the same store.
      let kv = memKvStore()
      var stopped = initTestChain(
        genesisBlk, securityParam = 1'u64, kv = kv, wallclock = clock)
      stopped.switchToOnline()
      for blk in blocks:
        doAssert stopped.tryApplyBlock(blk).isOk
      if lastOnline.isSome:
        stopped.db.putLastOnline(lastOnline.get)
      BlockProcessor.new(restoredChain(
        genesisBlk, kv, securityParam = 1'u64, wallclock = clock))

    # 1. No last online time -> Bootstrap
    let bpCold = restart([b1, b2], Opt.none(uint64))
    discard ForkChoiceLifecycle.init(bpCold)
    check bpCold.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap

    # 2. In the 20m grace period, LIB above genesis -> Online, gated until onIbdComplete
    let bpGrace = restart([b1, b2], Opt.some(nowUnix - 60))
    check bpGrace.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap
    let lcGrace = ForkChoiceLifecycle.init(bpGrace)
    check:
      bpGrace.consensus.forkChoiceRule == ForkChoiceRule.Online
      bpGrace.consensus.latestImmutable.id == id1
      not lcGrace.canProposeBlocks
    lcGrace.onIbdComplete()
    check lcGrace.canProposeBlocks

    # 3. Last online time later than the start-up time (the clock went back) -> Bootstrap
    let bpSkew = restart([b1, b2], Opt.some(nowUnix + 300))
    discard ForkChoiceLifecycle.init(bpSkew)
    check bpSkew.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap

    # 4. Explicit --bootstrap CLI flag overrides a restart in the grace period -> Bootstrap
    withTempDir(tmpDir, "test_lifecycle_restart"):
      let
        defaultConf = LBNodeConf.loadWithBanners(
          "", "", [], environment = ["--circuits-dir=" & tmpDir]
        ).get
        bootstrapConf = LBNodeConf.loadWithBanners(
          "", "", [], environment = ["--circuits-dir=" & tmpDir, "--bootstrap"]
        ).get
        bpExplicit = restart([b1, b2], Opt.some(nowUnix - 60))
      check:
        not defaultConf.bootstrap
        bootstrapConf.bootstrap
      discard ForkChoiceLifecycle.init(
        bpExplicit, explicitBootstrap = bootstrapConf.bootstrap
      )
      check bpExplicit.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap

    # 5. Offline longer than 20m -> Bootstrap, and the LIB stays at the stored LIB
    let bpStale = restart([b1, b2], Opt.some(nowUnix - graceSecs - 10))
    discard ForkChoiceLifecycle.init(bpStale)
    check:
      bpStale.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap
      bpStale.consensus.latestImmutable.id == id1

    # 6. LIB at genesis (one block, `securityParam = 1`) -> Bootstrap
    let bpGenLib = restart([b1], Opt.some(nowUnix - 60))
    discard ForkChoiceLifecycle.init(bpGenLib)
    check:
      bpGenLib.consensus.latestImmutable.id == gid
      bpGenLib.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap

  asyncTest "onIbdComplete with non-zero duration transitions after timer expires":
    let
      bp = BlockProcessor.new(initTestChain(testGenesisBlock()))
      lifecycle = ForkChoiceLifecycle.init(
        bp, prolongedBootstrapDuration = chronos.milliseconds(50))

    check:
      bp.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap
      not lifecycle.canProposeBlocks
    lifecycle.onIbdComplete()

    # Before duration expires, still in Bootstrap
    check:
      bp.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap
      not lifecycle.canProposeBlocks
      bp.db.lastOnline().isNone
      waitUntil(lifecycle.canProposeBlocks, timeout = chronos.seconds(1))

    check:
      bp.consensus.forkChoiceRule == ForkChoiceRule.Online
      bp.db.lastOnline().isSome
    await lifecycle.stop()

  asyncTest "start and stop manages heartbeat and prolonged bootstrap timers safely in Bootstrap mode":
    let
      bp = BlockProcessor.new(initTestChain(testGenesisBlock()))
      lifecycle = ForkChoiceLifecycle.init(bp)
    lifecycle.start()
    check not lifecycle.canProposeBlocks

    lifecycle.onIbdComplete()
    check not lifecycle.canProposeBlocks

    await lifecycle.stop()
    check:
      # Processor remains in Bootstrap because timer was cancelled before expiry
      bp.consensus.forkChoiceRule == ForkChoiceRule.Bootstrap
      not lifecycle.canProposeBlocks
      # Persist in Bootstrap mode does not write the last online time
      bp.db.lastOnline().isNone

{.pop.}
