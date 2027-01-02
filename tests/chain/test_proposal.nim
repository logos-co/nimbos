# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/tables,
  results,
  libp2p/crypto/ed25519/ed25519,
  ../../logos_chain/chain/chain,
  ../../logos_chain/core/types,
  ../../logos_chain/core/crypto/types,
  ../../logos_chain/core/mantle/[operations, primitives, proofs, tx_hashing, tx_types, utxo],
  ../core/mantle/test_helpers,
  ../ledger/[sdp/test_helpers, test_helpers],
  ../logos_chain/sync/helpers,
  ../zk/zksign_helpers,
  ../testutil

from ../../logos_chain/utils/dynamic_merkle_tree import root

func configWithMaxBytes(maxBytes: int): LedgerConfig =
  ## `testLedgerConfig` with `maxBytes` as `max_transactions_size` of its era.
  var record = testEraRecord()
  record.cryptarchia.maxTransactionsSize = uint32(maxBytes)
  testLedgerConfigOf(record)

suite "chain/proposal":
  test "selectTxsForProposal lazily caches byteSize and execGas":
    var m = Mempool.init(testEras())
    let tx1 = mkValidTxWithOps(1, 1)
    check m.addAt(tx1, SlotNumber(1)) == true

    # Initially metrics are uncomputed (Opt.none)
    check:
      m.txs[tx1.hash].byteSize.isNone
      m.txs[tx1.hash].execGas.isNone

    var state = testGenesisLedgerState()
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0

    let refs = m.selectProposalReferences(
      state, testLedgerConfig, SlotNumber(10),
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig).get
    check:
      refs.len == 1
      # After selection, metrics are cached
      m.txs[tx1.hash].execGas.isSome
      m.txs[tx1.hash].byteSize.get == tx1.byteLen

  test "selectProposalReferences enforces max_transactions_size of the era":
    var m = Mempool.init(testEras())
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)

    check:
      m.addAt(tx1, SlotNumber(1)) == true
      m.addAt(tx2, SlotNumber(2)) == true

    var state = testGenesisLedgerState()
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0

    let
      tx1Bytes = tx1.byteLen
      tx2Bytes = tx2.byteLen
      # With byte limit allowing only 1 tx
      refs = m.selectProposalReferences(
        state, configWithMaxBytes(tx1Bytes + tx2Bytes - 1), SlotNumber(10),
        verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig,
      ).get
    check:
      refs.len == 1
      refs[0] == tx1.hash

    # With byte limit allowing both txs
    let refsAll = m.selectProposalReferences(
      state, configWithMaxBytes(tx1Bytes + tx2Bytes), SlotNumber(10),
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig,
    ).get
    check:
      refsAll.len == 2
      refsAll[0] == tx1.hash
      refsAll[1] == tx2.hash

  test "selectProposalReferences stops at max_transactions of the era":
    # Fails on a fixed limit of 1024 transactions.
    var
      m = Mempool.init(testEras())
      state = testGenesisLedgerState()
      record = testEraRecord()
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0
    check:
      m.addAt(tx1, SlotNumber(1))
      m.addAt(tx2, SlotNumber(2))

    record.cryptarchia.maxTransactions = 1
    let refs = m.selectProposalReferences(
      state, testLedgerConfigOf(record), SlotNumber(10),
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig,
    ).get
    record.cryptarchia.maxTransactions = 2
    let refsAll = m.selectProposalReferences(
      state, testLedgerConfigOf(record), SlotNumber(10),
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig,
    ).get
    check:
      refs == @[tx1.hash]
      refsAll == @[tx1.hash, tx2.hash]

  test "selectProposalReferences applies max_transactions of the era of the slot":
    # Era 1 starts at slot 200 and permits 1 transaction.
    var
      m = Mempool.init(testEras())
      state = testGenesisLedgerState()
      cfg = testLedgerConfig
    let
      tx1 = mkValidTxWithOps(1, 1)
      tx2 = mkValidTxWithOps(1, 2)
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0
    cfg.eras = twoErasWith:
      record.cryptarchia.maxTransactions = 1
    check:
      m.addAt(tx1, SlotNumber(1))
      m.addAt(tx2, SlotNumber(2))
    template selectAt(slot: uint64): seq[Hash32] =
      m.selectProposalReferences(
        state, cfg, SlotNumber(slot),
        verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig,
      ).get
    check:
      selectAt(199) == @[tx1.hash, tx2.hash]
      selectAt(200) == @[tx1.hash]

  test "selectProposalReferences stops search after MaxConsecutiveCandidateMisses":
    var m = Mempool.init(testEras())
    let
      initialTx = mkValidTxWithOps(1, 1)
      initialTxBytes = initialTx.byteLen
    check m.addAt(initialTx, SlotNumber(1)) == true

    # Add 10 oversized transactions that exceed budget (10 consecutive misses)
    for i in 2 .. 11:
      let overTx = mkValidTxWithOps(50, i)
      check m.addAt(overTx, SlotNumber(1)) == true

    # Add 1 tiny transaction at the end that would fit within budget if search continued
    let
      tinyTx = mkValidTxWithOps(1, 12)
      tinyTxBytes = tinyTx.byteLen
    check m.addAt(tinyTx, SlotNumber(1)) == true

    var state = testGenesisLedgerState()
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0

    let refs = m.selectProposalReferences(
      state, configWithMaxBytes(initialTxBytes + tinyTxBytes), SlotNumber(10),
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig,
    ).get
    # Search terminated after MaxConsecutiveCandidateMisses (10 misses), tinyTx was not evaluated
    check:
      refs.len == 1
      refs[0] == initialTx.hash

  test "selectProposalReferences continues search when misses < MaxConsecutiveCandidateMisses":
    var m = Mempool.init(testEras())
    let
      initialTx = mkValidTxWithOps(1, 1)
      initialTxBytes = initialTx.byteLen
    check m.addAt(initialTx, SlotNumber(1)) == true

    # Add 9 oversized transactions that exceed budget (9 misses < MaxConsecutiveCandidateMisses)
    for i in 2 .. 10:
      let overTx = mkValidTxWithOps(50, i)
      check m.addAt(overTx, SlotNumber(1)) == true

    # Add 1 tiny transaction at the end that fits within budget
    let
      tinyTx = mkValidTxWithOps(1, 11)
      tinyTxBytes = tinyTx.byteLen
    check m.addAt(tinyTx, SlotNumber(1)) == true

    var state = testGenesisLedgerState()
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0

    let refs = m.selectProposalReferences(
      state, configWithMaxBytes(initialTxBytes + tinyTxBytes), SlotNumber(10),
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig,
    ).get
    # Search did not cut off (9 misses < 10), so tinyTx was evaluated and included
    check:
      refs.len == 2
      refs[0] == initialTx.hash
      refs[1] == tinyTx.hash

  proc testTransientRetention(
      transientTx: ValidSignedMantleTx,
      setupState: proc(s: var LedgerState) {.gcsafe, raises: [].} = nil,
  ) =
    var
      m = Mempool.init(testEras())
      state = testGenesisLedgerState()
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0

    if setupState != nil:
      setupState(state)

    check:
      m.addAt(transientTx, SlotNumber(1)) == true
      m.len == 1

    let refs = m.selectProposalReferences(
      state, testLedgerConfig, SlotNumber(10),
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig,
    ).get
    check:
      # Not selected because prerequisite condition is not yet satisfied
      refs.len == 0
      # Transient transaction is NOT purged; it remains in active mempool for subsequent blocks
      transientTx.hash in m.txs
      m.len == 1

  test "selectTxsForProposal retains transactions with transient InvalidNote in mempool":
    let
      u = mkUtxo(value = 100, pkSeed = 1, opIdSeed = 99)
      pk = mkZkPubKey(1)
      # txTransient spends note 'u.id' which does not exist in genesis state (InvalidNote)
      txTransient = mkValidTransferTx([u.id], [Note(value: 50, zkPublicKey: pk)])
    testTransientRetention(txTransient)

  test "selectTxsForProposal retains transactions with transient InvalidParent in mempool":
    var
      cid: ChannelId
      parentHash: Hash32
    cid[0] = 42
    parentHash[0] = 99 # Non-zero parent for brand-new channel -> InvalidParent (parent tip not confirmed yet)
    let
      payload = ChannelInscribePayload(
        channelId: cid,
        inscription: @[byte 0x01, 0x02],
        parent: parentHash,
        signer: testTxKeyPair.pubkey,
      )
      op = createChannelInscribeOp(payload)
      mtx = MantleTx(ops: @[op])
      txHash = mantleTxHash(mtx).get
      sig = sign(testTxKeyPair.seckey, txHash)
      txTransient = SignedMantleTx(
        tx: mtx,
        opProofs: @[OpProof(kind: opfChannelInscribe, ed25519SigProof: sig)],
      )
    testTransientRetention(mkValidTx(mkHashedSignedTx(txTransient, txHash)))

  test "selectTxsForProposal retains transactions with state-dependent InvalidTxProof in mempool":
    var cid: ChannelId
    cid[0] = 77
    let
      kp1 = testTxKeyPair
      op = ChannelConfigPayload(
        channel: cid, keys: @[kp1.pubkey],
        configurationThreshold: 1, transferThreshold: 1,
      )
      proof = ChannelMultiSigProof(
        signatures: @[sign(kp1.seckey, default(Hash32))],
        indexes: @[ChannelKeyIndex(99)],
      )
      tx = SignedMantleTx(
        tx: MantleTx(ops: @[createChannelConfigOp(op)]),
        opProofs: @[OpProof(kind: opfChannelConfig, channelConfigOpProof: proof)],
      )
    testTransientRetention(
      mkValidTx(tx),
      setupState = proc(s: var LedgerState) =
        s.mantleLedger = seedMantle(cid, [kp1.pubkey], transferThreshold = 1)
    )

  test "selectProposalReferences evicts transactions with permanent PermanentInvalidTxProof from mempool":
    check installZksignVk(zksignFixtureVk)
    var
      m = Mempool.init(testEras())
      state = testGenesisLedgerState()
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0

    let u = mkUtxo(value = 100, pkSeed = 1, opIdSeed = 42)
    state.cryptarchiaLedger = state.cryptarchiaLedger.insertMintedUtxos(@[u])

    let
      pk = mkZkPubKey(1)
      # txInvalid spends note 'u.id' which exists in state, but carries default (all-zero) ZkSigProof,
      # causing LedgerError.PermanentInvalidTxProof during tryApplyTx
      txInvalid = mkValidTransferTx([u.id], [Note(value: 50, zkPublicKey: pk)])
    check:
      m.addAt(txInvalid, SlotNumber(1)) == true
      txInvalid.hash in m
      m.len == 1

    let refs = m.selectProposalReferences(
      state, testLedgerConfig, SlotNumber(10),
      verifyPoq = acceptAllPoq, verifyZk = verifyZkSig,
    ).get
    check:
      # Transaction rejected from proposal
      refs.len == 0
      # Cryptographically invalid transaction is permanently evicted from mempool
      txInvalid.hash notin m.txs
      txInvalid.hash notin m
      m.len == 0

  test "constructProposal selects from mempool, creates header, and signs with leader key":
    let
      validGenesisTx = testValidGenesisTx()
      genesis = createGenesisBlock(validGenesisTx)
      gid = blockId(genesis.header)
      cid = mkChannelId(77)
      uDep = mkUtxo(value = 100, pkSeed = 1, opIdSeed = 31)
      uStake = mkUtxo(value = 200, pkSeed = 2, opIdSeed = 32)
      decl = DeclarationMessage(
        serviceType: ServiceType.bn,
        locators: @[],
        providerId: mkProvider(7),
        serviceNoteId: uStake.id,
        zkId: mkZkPubKey(7),
      )
    var chain = initTestChain(
      genesis, securityParam = 10, zkSigVerifier = acceptAllZkSig)
    chain.switchToOnline()
    var state = chain.ledger.state(gid).get
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0
    state.cryptarchiaLedger = state.cryptarchiaLedger.insertMintedUtxos([uDep, uStake])
    state.mantleLedger = seedMantle(
      cid, [testTxKeyPair.pubkey], transferThreshold = 1)
    chain.ledger.commitUpdate(gid, state)

    let
      tx = mkValidTxWithOps(1, 1)
      zkOpsTx = mkValidTx(unhashedTx([
        createChannelDepositOp(ChannelDepositPayload(
          channel: cid, inputs: Inputs(noteIds: @[uDep.id]), metadata: @[])),
        createSdpDeclareOp(decl),
        createSdpWithdrawOp(WithdrawMessage(
          declarationId: declarationId(decl), nonce: nonce(0, 1))),
      ]))
    check:
      chain.mempool.addAt(tx, SlotNumber(1))
      chain.mempool.addAt(zkOpsTx, SlotNumber(1))

    var pol = default(ProofOfLeadership)
    pol.leaderKey = testTxKeyPair.pubkey

    let proposal = chain.mempool.constructProposal(
      consensus = chain.consensus,
      blockStore = chain.blockStore,
      ledger = chain.ledger,
      currentSlot = SlotNumber(10),
      parentBlock = gid,
      proofOfLeadership = pol,
      leaderSecKey = testTxKeyPair.seckey,
    ).get
    check:
      proposal.header.slot == SlotNumber(10)
      proposal.header.parentBlock == gid
      proposal.header.proofOfLeadership.leaderKey == testTxKeyPair.pubkey
      proposal.references.len == 2
      proposal.references[0] == txReference(tx.hash)
      proposal.references[1] == txReference(zkOpsTx.hash)
      proposal.uncleHeaders.len == 0
      verify_signature(proposal.header, proposal.signature)

    # The proposal admits and applies cleanly using Ledger.zkSigVerifier.
    let admittedBlk = admitProposal(proposal, chain.mempool, chain.eras).expect("proposal admits")
    check:
      admittedBlk.validTxs.len == 2
      chain.tryApplyProposalBlock(admittedBlk).isOk

  test "constructProposal filters occupied and expired uncles, keeps sibling-branch refs, and applies cleanly":
    let
      validGenesisTx = testValidGenesisTx()
      genesis = createGenesisBlock(validGenesisTx)
      gBlock = initGenesisBlock(validGenesisTx)
    var chain = initTestChain(genesis, securityParam = 10, uncleWindowSlots = 6)
    chain.switchToOnline()

    # b1 at slot 1 (will be outside window [10 - 6 = 4, 10] when proposing at slot 10)
    let
      b1 = childBlock(gBlock.header, blockId(gBlock.header), 1, [])
      uExpired = childBlock(b1.header, blockId(b1.header), 2, [], tag = 1)
      b2 = childBlock(b1.header, blockId(b1.header), 4, [])
      # uCarried (slot 5) will be referenced by canonical b3 -> its slot becomes occupied on B's chain
      uCarried = childBlock(b2.header, blockId(b2.header), 5, [], tag = 2)
      # uOnChainSlot (slot 7) shares slot 7 with canonical b3 -> occupied on B's chain
      uOnChainSlot = childBlock(b2.header, blockId(b2.header), 7, [], tag = 3)
      # uValid (slot 6) is referenced ONLY by competing sibling fork `siblingCarrier`, NOT on B's chain
      uValid = childBlock(b2.header, blockId(b2.header), 6, [], tag = 4)
      # uSameSlot (slot 10) is not strictly older than currentSlot (10) -> excluded
      uSameSlot = childBlock(b2.header, blockId(b2.header), 10, [], tag = 5)
    for blk in [b1, uExpired, b2, uCarried, uOnChainSlot, uValid, uSameSlot]:
      check chain.tryApplyBlock(blk).isOk

    let
      b3 = childBlock(
        b2.header, blockId(b2.header), 7, [],
        [SignedHeader(header: uCarried.header, signature: uCarried.signature)])
      siblingCarrier = childBlock(
        b2.header, blockId(b2.header), 8, [],
        [SignedHeader(header: uValid.header, signature: uValid.signature)], tag = 9)
    check:
      chain.tryApplyBlock(b3).isOk
      chain.tryApplyBlock(siblingCarrier).isOk

    var pol = default(ProofOfLeadership)
    pol.leaderKey = testTxKeyPair.pubkey

    # Both uValid (slot 6) and siblingCarrier (slot 8) are valid uncles off b2 on b3's chain.
    let proposal = chain.mempool.constructProposal(
      consensus = chain.consensus,
      blockStore = chain.blockStore,
      ledger = chain.ledger,
      currentSlot = SlotNumber(10),
      parentBlock = blockId(b3.header),
      proofOfLeadership = pol,
      leaderSecKey = testTxKeyPair.seckey,
    ).get
    check:
      proposal.uncleHeaders.len == 2
      proposal.uncleHeaders[0].header == uValid.header
      proposal.uncleHeaders[1].header == siblingCarrier.header

    let admitted = admitProposal(proposal, chain.mempool, chain.eras).expect("proposal admits")
    check:
      chain.tryApplyProposalBlock(admitted).isOk
      chain.consensus.canonicalTip.id == blockId(proposal.header)

    # Unknown parent, pruned ledger state, or currentSlot <= parentSlot returns explicit ProposalError
    var unknownParent: BlockId
    unknownParent[0] = 0xfe
    chain.ledger.pruneStateAt(blockId(b1.header))
    check:
      chain.mempool.constructProposal(
        consensus = chain.consensus,
        blockStore = chain.blockStore,
        ledger = chain.ledger,
        currentSlot = SlotNumber(11),
        parentBlock = unknownParent,
        proofOfLeadership = pol,
        leaderSecKey = testTxKeyPair.seckey,
      ).error == ProposalError.UnknownParent
      chain.mempool.constructProposal(
        consensus = chain.consensus,
        blockStore = chain.blockStore,
        ledger = chain.ledger,
        currentSlot = SlotNumber(11),
        parentBlock = blockId(b1.header),
        proofOfLeadership = pol,
        leaderSecKey = testTxKeyPair.seckey,
      ).error == ProposalError.MissingLedgerState
      chain.mempool.constructProposal(
        consensus = chain.consensus,
        blockStore = chain.blockStore,
        ledger = chain.ledger,
        currentSlot = proposal.header.slot,
        parentBlock = blockId(proposal.header),
        proofOfLeadership = pol,
        leaderSecKey = testTxKeyPair.seckey,
      ).error == ProposalError.SlotNotAfterParent
      chain.mempool.constructProposal(
        consensus = chain.consensus,
        blockStore = chain.blockStore,
        ledger = chain.ledger,
        currentSlot = high(SlotNumber),
        parentBlock = blockId(proposal.header),
        proofOfLeadership = pol,
        leaderSecKey = testTxKeyPair.seckey,
      ).error == ProposalError.EpochAdvanceFailed
      chain.mempool.selectProposalReferences(
        chain.ledger.state(blockId(proposal.header)).get,
        testLedgerConfig,
        proposal.header.slot,
        verifyPoq = acceptAllPoq,
        verifyZk = acceptAllZkSig,
      ).error == ProposalError.EpochAdvanceFailed

  test "selectProposalReferences sorts by descending priority tip and promotes unconfirmed children":
    var cid: ChannelId
    cid[0] = 88
    let
      uLow = mkUtxo(value = 100, pkSeed = 1, opIdSeed = 10)
      uMid = mkUtxo(value = 200, pkSeed = 2, opIdSeed = 11)
      uHigh = mkUtxo(value = 600, pkSeed = 3, opIdSeed = 12)
      uParent = mkUtxo(value = 650, pkSeed = 4, opIdSeed = 13)
      uDepFee = mkUtxo(value = 400, pkSeed = 5, opIdSeed = 14)
      voucher = block:
        var v: RewardVoucher
        v[0] = 1
        v
      # One committed voucher and a 400 pool: the claim mints a 400 note.
      leader = LeaderState.init().recordBlockLeader(voucher)
        .addPendingRewards(400).get.addEpochVouchers().get
    var state = testGenesisLedgerState()
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0
    state.cryptarchiaLedger = state.cryptarchiaLedger.insertMintedUtxos(
      [uLow, uMid, uHigh, uParent, uDepFee])
    state.mantleLedger = seedMantle(
      cid, [testTxKeyPair.pubkey], transferThreshold = 1)
    state.cryptarchiaLedger.leader = leader

    let
      pk = mkZkPubKey(9)
      (txLow, _) = mkTrivialSignedTransfer([uLow.id], [Note(value: 90, zkPublicKey: pk)])
      (txParent, parentOuts) = mkTrivialSignedTransfer([uParent.id], [Note(value: 600, zkPublicKey: pk)])
      (txChild, childOuts) = mkTrivialSignedTransfer([parentOuts[0]], [Note(value: 300, zkPublicKey: pk)])
      (txMid, _) = mkTrivialSignedTransfer([uMid.id], [Note(value: 100, zkPublicKey: pk)])
      (txHigh, _) = mkTrivialSignedTransfer([uHigh.id], [Note(value: 100, zkPublicKey: pk)])
      # ChannelDeposit (tip 280) deposits childOuts[0] -> defers behind txChild,
      # then wakes txWithdraw (tip 0), which releases depositedNote to wake txSpendChan (tip 250)
      depPayload = ChannelDepositPayload(
        channel: cid, inputs: Inputs(noteIds: @[childOuts[0]]), metadata: @[])
      depositedNote = Utxo(
        opId: opId(depPayload).get, outputIndex: 0,
        note: Note(value: 300, zkPublicKey: pk))
      txDeposit = mkValidTx(unhashedTx([
        createChannelDepositOp(depPayload),
        createTransferOp(TransferPayload(
          inputs: Inputs(noteIds: @[uDepFee.id]),
          outputs: Outputs(notes: @[Note(value: 120, zkPublicKey: pk)]))),
      ]).signedTx)
      withdrawMtx = MantleTx(ops: @[createChannelWithdrawOp(ChannelWithdrawPayload(
        channel: cid, inputs: Inputs(noteIds: @[depositedNote.id])))])
      withdrawHash = mantleTxHash(withdrawMtx).get
      withdrawProof = ChannelMultiSigProof(
        signatures: @[sign(testTxKeyPair.seckey, withdrawHash)],
        indexes: @[ChannelKeyIndex(0)],
      )
      txWithdraw = mkValidTx(mkHashedSignedTx(
        SignedMantleTx(
          tx: withdrawMtx,
          opProofs: @[OpProof(
            kind: opfChannelWithdraw, channelWithdrawOpProof: withdrawProof)]),
        withdrawHash))
      (txSpendChan, _) = mkTrivialSignedTransfer(
        [depositedNote.id], [Note(value: 50, zkPublicKey: pk)])
      # LeaderClaim (tip 0) mints the reward note, unlocking txSpendReward (tip 300)
      claim = LeaderClaimPayload(
        rewardsRoot: root(leader.voucherTree), voucherNullifier: fe(7), publicKey: pk)
      txClaim = mkValidTx(SignedMantleTx(
        tx: MantleTx(ops: @[createLeaderClaimOp(claim)]),
        opProofs: @[OpProof(
          kind: opfLeaderClaim, proofOfClaimProof: default(ProofOfClaimProof))]))
      rewardNote = Utxo(
        opId: opId(claim), outputIndex: 0, note: Note(value: 400, zkPublicKey: pk))
      (txSpendReward, _) = mkTrivialSignedTransfer(
        [rewardNote.id], [Note(value: 100, zkPublicKey: pk)])

    var m = Mempool.init(testEras())
    for tx in [txDeposit, txLow, txParent, txChild, txWithdraw, txSpendChan, txMid, txHigh, txClaim, txSpendReward]:
      check m.addAt(tx, SlotNumber(1))

    # Expected order:
    # 1. txHigh (tip 500)
    # 2. txMid (tip 100)
    # 3. txParent (tip 50) -> unlocks txChild (tip 300)
    # 4. txChild (tip 300) -> unlocks txDeposit (tip 280)
    # 5. txDeposit (tip 280) -> mints depositedNote, waking txWithdraw (tip 0) while txSpendChan stays deferred
    # 6. txLow (tip 10)
    # 7. txWithdraw (tip 0, before txClaim by arrival) -> releases depositedNote, waking txSpendChan (tip 250)
    # 8. txSpendChan (tip 250)
    # 9. txClaim (tip 0) -> mints 400, unlocking txSpendReward (tip 300)
    # 10. txSpendReward (tip 300)
    let refs = m.selectProposalReferences(
      state, testLedgerConfig, SlotNumber(10),
      verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig).get
    check refs == @[
      txHigh.hash, txMid.hash, txParent.hash, txChild.hash, txDeposit.hash,
      txLow.hash, txWithdraw.hash, txSpendChan.hash,
      txClaim.hash, txSpendReward.hash,
    ]

  test "selectProposalReferences skips transactions that overflow uint64 tip, reward, or cumulative fee bounds":
    const half = uint64.high div 2
    let
      uBig1 = mkUtxo(value = uint64.high, pkSeed = 1, opIdSeed = 21)
      uBig2 = mkUtxo(value = uint64.high, pkSeed = 1, opIdSeed = 22)
      uRewardOver = mkUtxo(value = uint64.high, pkSeed = 2, opIdSeed = 23)
      uHalf1 = mkUtxo(value = half + 100, pkSeed = 3, opIdSeed = 24)
      uHalf2 = mkUtxo(value = half + 90, pkSeed = 4, opIdSeed = 25)
    var state = testGenesisLedgerState()
    state.feeMarket.executionBaseFee = 0
    state.feeMarket.storageGasPrice = 0
    state.cryptarchiaLedger = state.cryptarchiaLedger.insertMintedUtxos(
      [uBig1, uBig2, uRewardOver, uHalf1, uHalf2])

    let
      pk = mkZkPubKey(9)
      # 1. balance = 2 * uint64.high - 10 > uint64.high -> narrow to uint64 tip fails
      (txSingleOverflow, _) = mkTrivialSignedTransfer(
        [uBig1.id, uBig2.id], [Note(value: 10, zkPublicKey: pk)])
      # 2. tip = uint64.high - 1 -> fits uint64, but leaderShare + tip overflows creditBlockRewards
      (txRewardOverflow, _) = mkTrivialSignedTransfer(
        [uRewardOver.id], [Note(value: 1, zkPublicKey: pk)])
      # 3. tip = half + 90 -> valid on its own
      (txHalf1, _) = mkTrivialSignedTransfer(
        [uHalf1.id], [Note(value: 10, zkPublicKey: pk)])
      # 4. tip = half + 80 -> valid on its own, but (half + 90) + (half + 80) overflows totalFeeTip
      (txHalf2, _) = mkTrivialSignedTransfer(
        [uHalf2.id], [Note(value: 10, zkPublicKey: pk)])

    var m = Mempool.init(testEras())
    for tx in [txSingleOverflow, txRewardOverflow, txHalf1, txHalf2]:
      check m.addAt(tx, SlotNumber(1))

    let
      refs = m.selectProposalReferences(
        state, testLedgerConfig, SlotNumber(10),
        verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig).get
      afterBlock1 = state.tryApplyTxns(
        [txHalf1], SlotNumber(10), default(BlockId),
        testLedgerConfig, acceptAllPoq, acceptAllZkSig).get
    m.pruneTxs([txHalf1], 10)
    check:
      refs == @[txHalf1.hash]
      state.tryApplyTxns(
        [txRewardOverflow], SlotNumber(10), default(BlockId),
        testLedgerConfig, acceptAllPoq, acceptAllZkSig).error ==
        LedgerError.GasOverflow
      # Block 2 in the same epoch: txHalf2's tip overflows pendingReward accumulated by Block 1
      m.selectProposalReferences(
        afterBlock1, testLedgerConfig, SlotNumber(11),
        verifyPoq = acceptAllPoq, verifyZk = acceptAllZkSig).get.len == 0
      afterBlock1.tryApplyTxns(
        [txHalf2], SlotNumber(11), default(BlockId),
        testLedgerConfig, acceptAllPoq, acceptAllZkSig).error ==
        LedgerError.BalanceOutOfRange

{.pop.}
