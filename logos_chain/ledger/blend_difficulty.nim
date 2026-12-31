# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

## Blend proof-of-work difficulty: per-epoch transaction-load tracking and
## the retarget controller.
## Spec: [Proof of Work §Blend Difficulty](https://github.com/logos-co/logos-lips/blob/b7301a67b5364a8dbe719f8b67b96b7f198d0a13/docs/blockchain/raw/proof-of-work.md#blend-difficulty)
##
## The value is consensus state and a proof-of-quota public input. All
## arithmetic runs on canonical integer representatives, never on field
## elements. Results stay below the field modulus, so the conversion back
## to a field element never reduces.

# The link in this file is to Proof of Work 1.0.0, the version that this
# code follows. In Proof of Work 1.2.0 the value carries over an epoch with
# no block in its first `PERIOD` slots, and this code does not follow it
# yet: https://github.com/logos-co/nimbos/issues/313

{.push raises: [], gcsafe.}

import
  results,
  stint,
  ../core/crypto/types,
  ../core/era/parameters

export results

type
  EpochLoad* = object
    ## Block and transaction totals of one epoch.
    blocks*: uint64
    txs*: uint64

  TxDensity* = object
    ## Rolling totals of the open epoch and of the last epoch that closed.
    # The controller reads only closed totals. An open epoch still grows,
    # so a value derived from it would depend on the read time.
    currentEpoch*: EpochLoad
    lastClosedEpoch*: Opt[EpochLoad]

const
  BlendBits = 1536
  # With `j >= 1` the base is below 2^(bit length of p - 1).
  BaseBits = UInt256.bits - Bn254POrder.leadingZeros - 1
  # `den` is T times the blocks of the epoch, two `uint64` values.
  DenBits = 2 * 8 * sizeof(uint64)

# The radicand is below 2^(BaseBits b) * 2^(DenBits b), as each power is at
# most `b`. The root search adds at most `b` bits. `previous * max_step` is
# below 2^318.
static:
  doAssert (BaseBits + DenBits + 1) * int(MaxBlendDamping) <= BlendBits

type BlendInt* = StUint[BlendBits]
  ## The width of the controller arithmetic.

const PMinusOne = stuint(Bn254POrder - 1.u256, BlendBits)

func recordBlock*(d: sink TxDensity, txsInBlock: uint64): TxDensity =
  ## Counts one applied block and its transactions into the open epoch.
  doAssert d.currentEpoch.blocks < high(uint64), "block count overflow"
  doAssert d.currentEpoch.txs <= high(uint64) - txsInBlock,
    "transaction count overflow"
  d.currentEpoch.blocks += 1
  d.currentEpoch.txs += txsInBlock
  d

func closeEpoch*(d: sink TxDensity): TxDensity =
  ## Closes the open epoch's totals and starts counting a new epoch.
  ## Call once per epoch crossed, so a skipped epoch closes as `(0, 0)`.
  d.lastClosedEpoch = Opt.some(d.currentEpoch)
  d.currentEpoch = EpochLoad()
  d

func lastClosedOrEmpty*(d: TxDensity): EpochLoad =
  ## The last closed epoch's totals, or zero load when none closed yet.
  d.lastClosedEpoch.valueOr:
    EpochLoad()

func toBlendInt(value: FieldElement): BlendInt =
  BlendInt.fromBytesLE(encodeFieldElement(value))

func fromBlendInt(value: BlendInt): FieldElement =
  # Callers keep the value below the modulus. The low 32 bytes carry it,
  # so the decode cannot fail.
  frFromBytesLE(value.toBytesLE().toOpenArray(0, 31)).expect(
    "value below the field modulus")

func blendBase(c: CryptarchiaParameters): BlendInt =
  ## `BLEND_DIFFICULTY_BASE` = ⌊p / 2^j⌋, with `j` the field `base_difficulty`.
  # `j` is in the range that `validate` permits.
  stuint(Bn254POrder shr int(c.baseDifficulty), BlendBits)

func blendDifficultyBase*(c: CryptarchiaParameters): FieldElement =
  ## `BLEND_DIFFICULTY_BASE` as a field element: the value of epochs 0 and 1.
  fromBlendInt(c.blendBase)

func integer_nth_root*(x: BlendInt, n: int): BlendInt =
  ## The floor of the real n-th root: the largest r with `r^n <= x`.
  ## `x` must have at most `BlendInt.bits - n` bits, else the search bound wraps.
  # An approximation that could be off by one would fork the chain.
  # The search starts from the bound of the spec pseudocode. `hi^n` is
  # above `x`, and it is below 2^(x.bitlen + n).
  doAssert n >= 1, "root degree must be positive"
  if n == 1:
    return x
  var
    lo = BlendInt.zero
    hi = BlendInt.one shl ((BlendBits - x.leadingZeros) div n + 1)
  while lo < hi - BlendInt.one:
    let mid = (lo + hi) shr 1
    if mid.pow(n) <= x:
      lo = mid
    else:
      hi = mid
  lo

func compute_epoch_blend_difficulty*(
    load: EpochLoad, previous: FieldElement, c: CryptarchiaParameters
): FieldElement =
  ## Retargets the threshold from one closed epoch's load:
  ## `d = BASE / load^alpha`, clamped to `[previous / k, previous * k]`.
  # `c` is the record of the era of the epoch that the value is for.
  # `validate` keeps `a` at least 1 and `a + offset` at most 4, and
  # `max_step` and `target_transactions_per_block` at least 1.
  let
    a = int(c.dampingNum)
    b = a + int(c.dampingDenOffset)
    step = stuint(c.maxStep, BlendBits)
    prev = toBlendInt(previous)
    lo = prev div step
    # The modulus cap is necessary: an idle network would double past the
    # modulus, and then every ticket would satisfy the threshold.
    hi = min(prev * step, PMinusOne)
  if load.txs == 0:
    # No load observed. Ease as far as this epoch's clamp allows.
    return fromBlendInt(hi)
  let
    # The load stays an exact ratio `num / den`. Only the final root is
    # floored, so the result is at most one unit from the exact value.
    num = stuint(load.txs, BlendBits)
    den = stuint(c.targetTransactionsPerBlock, BlendBits) *
      stuint(load.blocks, BlendBits)
    radicand = c.blendBase.pow(b) * den.pow(a) div num.pow(a)
  fromBlendInt(clamp(integer_nth_root(radicand, b), lo, hi))

{.pop.}
