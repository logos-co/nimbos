# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## End-to-end epoch wiring against the real devnet deployment settings:
## settings → LedgerConfig, genesis block → ceremony seed, and a seeded
## genesis ledger state (exercising the f = 1/20 lottery constants on the
## actual devnet configuration).

# `gcsafe` deliberately omitted: `parseDeploymentSettings` (YAML) is not
# GC-safe, matching `tests/chain/test_devnet_genesis_mantle_tx.nim`.
{.push raises: [].}
{.used.}

import
  std/[os, strutils, tables],
  results,
  stew/[byteutils, io2],
  stint,
  ../testutil,
  ../../logos_chain/chain/chain,
  ../../logos_chain/deployment/deployment_settings,
  ../../logos_chain/ledger/poq_verifier,
  ../deployment_test_helpers

const
  testsDir = currentSourcePath.rsplit({os.DirSep, os.AltSep}, 1)[0]
  deploymentSettingsPath = testsDir / "../../config/deployment-settings.yaml"

let devnetDeploymentSettings = block:
  let dsText = readAllChars(deploymentSettingsPath).expect("valid deployment settings file")
  parseDeploymentSettings(dsText, deploymentSettingsPath.parentDir).expect("valid deployment settings")

func parseGenesis(ds: DeploymentSettings):
    tuple[validTx: ValidGenesisMantleTx, param: CryptarchiaParameter] =
  ## Genesis tx and the cryptarchia parameter it inscribes.
  let
    validTx = ds.genesisState.validGenesisTx
    param = cryptarchiaParameter(validTx).expect("valid cryptarchia parameter")
  (validTx, param)

proc initZeroFeeChain(ds: DeploymentSettings): Chain =
  var chain = Chain.init(ds, mockVerifyLeaderProof).expect("chain init")
  chain.switchToOnline()
  let genesis = ds.eras.start_time_of_era(0)
  chain.wallclock = proc(): WallclockSeconds = genesis + 100
  let gid = blockId(chain.genesisBlock.header)
  var s = chain.ledger.state(gid).get()
  s.feeMarket.executionBaseFee = 0
  s.feeMarket.storageGasPrice = 0
  chain.ledger.commitUpdate(gid, s)
  chain

suite "chain/epoch wiring (devnet deployment settings)":
  setup:
    let ds = devnetDeploymentSettings

  test "ledgerConfig derives the devnet schedule":
    let cfg = ledgerConfig(ds)
    check:
      # k = 30, f = 1/20 → base period 600, epoch length 6000, TSI window 3600
      cfg.eras.epochSchedule(0).basePeriodLength == 600
      cfg.eras.epoch_length(0) == 6000
      cfg.eras.epochSchedule(0).nonceContributionPeriod == 3600
      cfg.uncleWindowSlots == 240 # W = 12 blocks at f = 1/20

  test "ledgerConfig derives the PoW reward parameters":
    # These are the values of Proof of Work 1.1.0, Parameters: k = 2160,
    # f = 1/30, phases 3/3/4. N_b = 10 * 2160 = 21_600.
    var record = ds.eras.parameters(0)
    record.cryptarchia.securityParam = 2160
    record.cryptarchia.slotActivationCoeff = Ratio(num: 1, den: 30)
    record.cryptarchia.epochConfig = [3'u8, 3, 4]
    record.cryptarchia.minimumDifficulty = 26
    record.cryptarchia.emaSmoothingFactor = 9
    record.cryptarchia.emaSmoothingPrecision = 10
    record.cryptarchia.targetClaimsPerBlock = 10
    record.cryptarchia.rateNum = 1
    record.cryptarchia.rateDen = 200
    let spec = ds.withRecord(record)
    # The BN254 scalar field modulus divided by 2^26, computed by hand.
    const specCap = UInt256.fromHex(
      "0xc19139cb84c680a6e14116da06056174a0cfa121e6e5c2450f87d64fc")
    let cfg = ledgerConfig(spec)
    check:
      cfg.pow.rateDenominator == 43_200_000.u128 # 200 * 10 * 21_600
      cfg.pow.rewardTargetFloor == stuint(9, 512)
      cfg.pow.rewardTargetCap == specCap

  test "cryptarchiaParameter decodes the devnet ceremony values":
    let
      (_, param) = parseGenesis(ds)
      # Nonce derived by the ceremony from its pinned entropy_sources input.
      ceremonyNonce = frFromBytesLE(hexToByteArray[32](
        "2d2ddf918544bca603c5a291c7dd1b902d6769ff4b00021506780e075c06051a"
      )).expect("below the BN254 order")
    check:
      param.genesisTime == 0x69fe6991'u64
      param.epochNonce == ceremonyNonce

  test "fromGenesis builds a lottery-ready genesis state":
    let
      (validTx, param) = parseGenesis(ds)
      cfg = ledgerConfig(ds)
      state = LedgerState.fromGenesis(
        validTx, blockId(createGenesisHeader(validTx)), param.epochNonce,
        SdpRegistry.init(
          ds.eras.parameters(0),
          blendRewardsParams(
            ds.eras.parameters(0), ds.eras.epoch_length(0))), cfg).valueOr:
        check false
        return
    check:
      # Standalone ceremony notes (100000 + 100 + 100 + 1) plus the faucet note.
      state.latestUtxos.len == 5
      state.epochs.activeEpoch.epoch == 0
      state.epochs.nextEpoch.epoch == 1
      # faucet-filtered sum: the ~2^64 faucet mint is excluded.
      state.epochs.activeEpoch.totalStake == 100201
      state.epochs.activeEpoch.lottery0 != default(FieldElement)
      state.epochs.activeEpoch.lottery1 != default(FieldElement)
      state.epochs.blockDensity.periodStart == 0
      state.epochs.blockDensity.periodEnd == 3599
      # One Blend provider, declared on a ceremony note the Transfer created.
      state.sdp.state.declarations.len == 1
    for info in state.sdp.state.declarations.values:
      check state.latestUtxos.get(info.serviceNoteId).isSome

  test "Chain.init wires ledger, epoch state and clock from settings":
    let
      chain = Chain.init(ds, mockVerifyLeaderProof).valueOr:
        check false
        return
      genesisState = chain.ledger.state(
        blockId(chain.genesisBlock.header)).valueOr:
        check false
        return
    check:
      genesisState.latestUtxos.len == 5
      genesisState.epochs.activeEpoch.totalStake == 100201
      genesisState.epochs.nextEpoch.epoch == 1
      chain.currentWallclockSlot() > 0 # devnet genesis lies in the past

  # Fails when the slot before genesis wraps to a large slot.
  test "the wallclock slot counts from genesis, and is 0 before genesis":
    var chain = Chain.init(ds, mockVerifyLeaderProof).expect("chain init")
    let genesis = ds.eras.start_time_of_era(0)
    chain.wallclock = proc(): WallclockSeconds = genesis + 10
    check chain.currentWallclockSlot() == 10
    chain.wallclock = proc(): WallclockSeconds = genesis - 10
    check chain.currentWallclockSlot() == 0

  test "tryApplyBlock ingests a child of genesis end-to-end":
    var chain = Chain.init(ds, mockVerifyLeaderProof).valueOr:
      check false
      return
    let
      gid = blockId(chain.genesisBlock.header)
      b1 = childBlock(chain.genesisBlock.header, gid, SlotNumber(1), [])
      id1 = blockId(b1.header)
    check:
      chain.tryApplyBlock(b1).isOk
      chain.ledger.state(id1).isSome
      chain.consensus.canonicalTip.id == id1
    let dup = chain.tryApplyBlock(b1)
    check dup.isErr and dup.error.kind == BlockApplyErrorKind.AlreadyApplied

  test "tryApplyBlock rejects a slot beyond the wallclock":
    var chain = Chain.init(ds, mockVerifyLeaderProof).valueOr:
      check false
      return
    let
      gid = blockId(chain.genesisBlock.header)
      b1 = childBlock(
        chain.genesisBlock.header, gid, high(SlotNumber) - 1, [])
      r = chain.tryApplyBlock(b1)
    check r.isErr and r.error.kind == BlockApplyErrorKind.FutureSlot

  test "tryApplyBlock buffers an unknown parent into orphan pool":
    var chain = initZeroFeeChain(ds)
    var fakeParent: BlockId
    fakeParent[0] = 7'u8
    let
      orphan = childBlock(
        chain.genesisBlock.header, fakeParent, SlotNumber(1), [])
      r = chain.tryApplyBlock(orphan)
    check:
      r.isErr
      r.error.kind == BlockApplyErrorKind.OrphanBuffered
      chain.orphanPool.hasOrphan(blockId(orphan.header))

  test "tryApplyBlock removes block txs from mempool, re-adds on fork switch, and selects restored txs":
    var chain = initZeroFeeChain(ds)

    # 1. Add tx to mempool
    let
      dummyTx = validSignedTxWithOps(1, 1)
      txHash = dummyTx.hash
    check:
      chain.mempool.add(
        dummyTx, SlotNumber(0), chain.wallclock()) == true
      txHash in chain.mempool

    # 2. Ingest block b1 containing dummyTx
    let
      gid = blockId(chain.genesisBlock.header)
      b1 = childBlock(chain.genesisBlock.header, gid, SlotNumber(1), [dummyTx.hashed])
      id1 = blockId(b1.header)
    check:
      chain.tryApplyBlock(b1).isOk
      chain.consensus.canonicalTip.id == id1
      # Immediate removal from active mempool upon block addition
      txHash notin chain.mempool.txs
      chain.mempool.get(txHash).isOk # Retained in graceCache for fork proposals

    # 3. Build a longer fork (b2_fork at slot 2 from genesis, b3_fork at slot 3 from b2_fork)
    let
      b2_fork = childBlock(chain.genesisBlock.header, gid, SlotNumber(2), [])
      id2_fork = blockId(b2_fork.header)
    check:
      chain.tryApplyBlock(b2_fork).isOk
      # b2_fork height 1 is not strictly higher than b1 height 1, so tip remains id1
      chain.consensus.canonicalTip.id == id1
      txHash notin chain.mempool.txs

    # Add b3_fork extending b2_fork -> height 2 > height 1, triggering fork switch!
    let
      b3_fork = childBlock(b2_fork.header, id2_fork, SlotNumber(3), [])
      id3_fork = blockId(b3_fork.header)
    check:
      chain.tryApplyBlock(b3_fork).isOk
      chain.consensus.canonicalTip.id == id3_fork
      # Fork switch re-added dummyTx from the forked-off branch b1 back into active mempool!
      txHash in chain.mempool.txs

    # Proposal selection on the new tip picks up the restored dummyTx
    let refs = chain.mempool.selectProposalReferences(
      chain.ledger.state(id3_fork).get, ledgerConfig(ds),
      chain.currentWallclockSlot() + TxMaturitySlots,
      verifyPoq = verifyProofOfQuota,
      verifyZk = verifyZkSig,
    ).get
    check:
      refs.len == 1
      refs[0] == txHash

  test "tryApplyBlock retires a pending transaction whose age reaches the TTL":
    var chain = initZeroFeeChain(ds)
    let
      tx = validSignedTxWithOps(1, 1)
      txHash = tx.hash
      admittedAt = chain.wallclock()
      ttl = chain.eras.parametersInForce(admittedAt).mempool.transactionTtlInSeconds
      gid = blockId(chain.genesisBlock.header)
      b1 = childBlock(chain.genesisBlock.header, gid, SlotNumber(1), [])
      b2 = childBlock(b1.header, blockId(b1.header), SlotNumber(2), [])
    check chain.mempool.add(tx, SlotNumber(0), admittedAt)

    chain.wallclock = proc(): WallclockSeconds = admittedAt + ttl - 1
    check:
      chain.tryApplyBlock(b1).isOk
      txHash in chain.mempool.txs

    chain.wallclock = proc(): WallclockSeconds = admittedAt + ttl
    check:
      chain.tryApplyBlock(b2).isOk
      txHash notin chain.mempool.txs
      # A retired transaction stays resolvable for the grace period.
      chain.mempool.get(txHash).isOk

  test "multi-fork reorg correctly handles multiple competing branches":
    var chain = initZeroFeeChain(ds)

    let
      gid = blockId(chain.genesisBlock.header)
      tx1 = validSignedTxWithOps(1, 101)
      tx2 = validSignedTxWithOps(1, 102)
      tx3 = validSignedTxWithOps(1, 103)
      h1 = tx1.hash
      h2 = tx2.hash
      h3 = tx3.hash
      nowSlot = chain.currentWallclockSlot()

    check:
      chain.mempool.add(tx1, nowSlot, chain.wallclock())
      chain.mempool.add(tx2, nowSlot, chain.wallclock())
      chain.mempool.add(tx3, nowSlot, chain.wallclock())

    # Branch A: Genesis -> A1 (contains tx1) -> A2 (contains tx2) (height 2)
    let
      a1 = childBlock(chain.genesisBlock.header, gid, SlotNumber(1), [tx1.hashed])
      idA1 = blockId(a1.header)
    check chain.tryApplyBlock(a1).isOk
    let
      a2 = childBlock(a1.header, idA1, SlotNumber(2), [tx2.hashed])
      idA2 = blockId(a2.header)
    check:
      chain.tryApplyBlock(a2).isOk
      chain.consensus.canonicalTip.id == idA2
      # tx1 and tx2 removed from active mempool (retained in graceCache)
      h1 notin chain.mempool.txs
      h2 notin chain.mempool.txs
      h1 in chain.mempool # in graceCache
      h2 in chain.mempool # in graceCache
      h3 in chain.mempool.txs

    # Branch B: Genesis -> B1 -> B2 -> B3 (contains tx3) (height 3 > height 2)
    let
      b1 = childBlock(chain.genesisBlock.header, gid, SlotNumber(3), [])
      idB1 = blockId(b1.header)
    check chain.tryApplyBlock(b1).isOk
    let
      b2 = childBlock(b1.header, idB1, SlotNumber(4), [])
      idB2 = blockId(b2.header)
    check chain.tryApplyBlock(b2).isOk
    let
      b3 = childBlock(b2.header, idB2, SlotNumber(5), [tx3.hashed])
      idB3 = blockId(b3.header)
    check:
      chain.tryApplyBlock(b3).isOk
      chain.consensus.canonicalTip.id == idB3
      # Reorg from Branch A to Branch B: tx1 and tx2 restored to active mempool, tx3 removed
      h1 in chain.mempool.txs
      h2 in chain.mempool.txs
      h3 notin chain.mempool.txs
      h3 in chain.mempool # in graceCache

  test "tryApplyBlock prunes orphaned fork states from localTree and ledger upon finalization":
    var record = ds.eras.parameters(0)
    record.cryptarchia.securityParam = 2
    let dsSmallSec = ds.withRecord(record)
    var chain = initZeroFeeChain(dsSmallSec)
    let
      gid = blockId(chain.genesisBlock.header)
      # Branch A: Genesis -> A1 (slot 1) (height 1)
      a1 = childBlock(chain.genesisBlock.header, gid, SlotNumber(1), [])
      idA1 = blockId(a1.header)
    check:
      chain.tryApplyBlock(a1).isOk
      chain.consensus.canonicalTip.id == idA1

    # Branch B: Genesis -> B1 (slot 2) -> B2 (slot 3) -> B3 (slot 4)
    let
      b1 = childBlock(chain.genesisBlock.header, gid, SlotNumber(2), [])
      idB1 = blockId(b1.header)
    check chain.tryApplyBlock(b1).isOk
    let
      b2 = childBlock(b1.header, idB1, SlotNumber(3), [])
      idB2 = blockId(b2.header)
    check chain.tryApplyBlock(b2).isOk
    let
      b3 = childBlock(b2.header, idB2, SlotNumber(4), [])
      idB3 = blockId(b3.header)
    check:
      chain.tryApplyBlock(b3).isOk
      chain.consensus.canonicalTip.id == idB3

      # With securityParam = 2 and tip height = 3, LIB advances to B1 (height 3 - 2 = 1).
      # Orphaned Fork A block A1 at height 1 is pruned from both tree and ledger.
      not chain.consensus.hasBlock(idA1)
      chain.ledger.state(idA1).isNone

      # Genesis at height 0 (strictly older than LIB at height 1) has its state pruned from ledger,
      # while its Block remains in localTree for IBD syncing.
      chain.ledger.state(gid).isNone
      chain.consensus.hasBlock(gid)

      # Canonical branch B blocks remain in both tree and ledger.
      chain.consensus.hasBlock(idB1)
      chain.consensus.hasBlock(idB2)
      chain.consensus.hasBlock(idB3)
      chain.ledger.state(idB1).isSome
      chain.ledger.state(idB2).isSome
      chain.ledger.state(idB3).isSome

  test "selectTxsForProposal automatically advances epochs across boundaries":
    var chain = initZeroFeeChain(ds)
    # The wallclock is at slot 7000, so slot 6500 is not in the future.
    let genesis = ds.eras.start_time_of_era(0)
    chain.wallclock = proc(): WallclockSeconds = genesis + 7000

    let
      gid = blockId(chain.genesisBlock.header)
      tx = validSignedTxWithOps(1, 101)
    check chain.mempool.add(
      tx, SlotNumber(0), chain.wallclock())

    let tipState = chain.ledger.state(gid).get()
    check tipState.epochs.activeEpoch.epoch == 0

    # Proposal at slot 6500 crosses epoch 0 (epoch length = 6000 slots)
    let refs = chain.mempool.selectProposalReferences(
      tipState, ledgerConfig(ds), SlotNumber(6500),
      verifyPoq = verifyProofOfQuota, verifyZk = verifyZkSig,
    ).get
    check:
      refs.len == 1
      refs[0] == tx.hash

    # Verify that a block constructed from this proposal is valid and admitted to localTree & ledger
    let
      blk = childBlock(chain.genesisBlock.header, gid, SlotNumber(6500), [tx.hashed])
      blkId = blockId(blk.header)
    check:
      chain.tryApplyBlock(blk).isOk
      chain.consensus.hasBlock(blkId)
      chain.consensus.canonicalTip.id == blkId

    # Verify that the post-application ledger state has officially transitioned to Epoch 1
    let appliedState = chain.ledger.state(blkId).get()
    check:
      appliedState.epochs.activeEpoch.epoch == 1
      appliedState.epochs.nextEpoch.epoch == 2

  test "tryApplyBlock rejects statelessly invalid transaction with detailed error":
    var chain = Chain.init(ds, mockVerifyLeaderProof).valueOr:
      check false
      return
    let
      gid = blockId(chain.genesisBlock.header)
      badBody = MantleTx(ops: @[createTransferOp(TransferPayload(
        inputs: Inputs(noteIds: @[]),
        outputs: Outputs(notes: @[Note(value: 100, zkPublicKey: default(ZkPublicKey))]),
      ))])
      badTx = SignedMantleTx(
        tx: badBody,
        opProofs: @[OpProof(kind: opfTransfer, transferProof: default(ZkSigProof))],
      )
      badHtx = mkHashedSignedTx(badTx)
      b1 = childBlock(
        chain.genesisBlock.header, gid, SlotNumber(1),
        [badHtx])
      r = chain.tryApplyBlock(b1)
    check:
      r.isErr
      r.error.kind == BlockApplyErrorKind.StatelessTxRejected
      r.error.statelessError == StatelessLedgerError.EmptyInputs

{.pop.}
