# Telcoin Network — Security Audit Findings

## Contest Metadata

| Property | Detail |
|:---------|:-------|
| **Contest** | Telcoin Network |
| **Protocol** | EVM Layer 1 blockchain for the Telcoin Platform |
| **Platform** | Cantina |
| **Duration** | Jun 17, 2025 → Jul 15, 2025 |
| **Contest Link** | [cantina.xyz/code/26d5255b...](https://cantina.xyz/code/26d5255b-6f68-46cf-be55-81dd565d9d16/overview) |

---

## Finding Summary

| ID | Title | Severity |
|:--:|:------|:--------:|
| [M-1](#m-1-bls-public-key-collision-in-genesis-validator-registration) | BLS Public Key Collision in Genesis Validator Registration | 🟡 Medium |
| [L-1](#l-1-unbounded-validator-enumeration-leading-to-dos-in-critical-protocol-functions) | Unbounded Validator Enumeration Leading to DoS in Critical Protocol Functions | 🔵 Low |
| [L-2](#l-2-double-counting-committee-size-reduction-after-validator-ejection) | Double-Counting Committee Size Reduction After Validator Ejection | 🔵 Low |

---

## [M-1] BLS Public Key Collision in Genesis Validator Registration

### Finding Metadata

| Property | Detail |
|:---------|:-------|
| **Severity** | 🟡 Medium |
| **Category** | Missing State Initialization — Uniqueness Invariant Violation |
| **Contract** | `ConsensusRegistry` |
| **Functions** | `constructor()`, `_recordStaked()` |

---

### Summary

The `ConsensusRegistry` constructor initializes genesis validators without registering their BLS public keys in the `usedBLSPubkeys` mapping. Because `_recordStaked()` — the function used for all post-genesis validator registrations — relies exclusively on this mapping to enforce BLS key uniqueness, genesis validator BLS keys can be freely reused by any subsequent staker. This allows key duplication attacks, equivocation, and potential consensus manipulation.

---

### Vulnerability Details

#### Root Cause

The `_recordStaked()` function correctly registers each validator's BLS key hash in `usedBLSPubkeys` to prevent duplication. However, the `constructor()` that initializes genesis validators performs the same validator setup without the corresponding mapping update, leaving an incomplete uniqueness registry from the moment the contract is deployed.

#### Code Evidence

`_recordStaked()` — enforces uniqueness for all post-genesis validators:

```solidity
function _recordStaked(...) internal {
    bytes32 blsPubkeyHash = keccak256(blsPubkey);
    if (usedBLSPubkeys[blsPubkeyHash]) revert DuplicateBLSPubkey(); // ✅ Duplicate check
    usedBLSPubkeys[blsPubkeyHash] = true;                           // ✅ Marks key as used
    // ...
}
```

`constructor()` — initializes genesis validators **without** registering their BLS keys:

```solidity
constructor(...) {
    for (uint256 i; i < initialValidators_.length; ++i) {
        ValidatorInfo memory currentValidator = initialValidators_[i];

        // Validates key length — but does not mark it as used
        if (currentValidator.blsPubkey.length != 96) {
            revert InvalidBLSPubkey();
        }

        validators[currentValidator.validatorAddress] = currentValidator;
        // ❌ usedBLSPubkeys is never updated here
        //    → genesis validator BLS keys remain available for re-registration
    }
}
```

#### Attack Vector

```
Deployment
  └─► constructor() initializes N genesis validators
  └─► usedBLSPubkeys remains empty for all N genesis BLS keys

Post-deployment
  └─► Attacker observes genesis validator BLS key (public on-chain)
  └─► Attacker calls stake() with an identical BLS key
  └─► _recordStaked() checks usedBLSPubkeys → key not found → no revert
  └─► Attacker registers as a validator with a duplicate BLS key ✅ (exploit succeeds)
```

---

### Impact

**Severity: MEDIUM**

- **Validator Impersonation** — An attacker controlling a duplicate BLS key can sign protocol messages that appear to originate from a legitimate genesis validator.
- **Equivocation Attacks** — Two validators sharing a BLS key can produce conflicting signed messages (e.g., double-voting on blocks), a class of attack that BLS key uniqueness is specifically designed to prevent.
- **Consensus Instability** — Validators with duplicate signing keys create ambiguity in attribution, potentially causing consensus failures or triggering slashing of the legitimate genesis validator.
- **Security Model Violation** — The protocol's accountability model assumes unique signing keys per validator. This assumption is broken from genesis.

---

### Likelihood

**Likelihood: MEDIUM**

- The vulnerability is present from contract deployment and requires no complex pre-conditions to exploit.
- Genesis validator BLS public keys are on-chain data and may be publicly discoverable.
- An attacker needs only to extract a genesis BLS key and submit it through the normal staking flow.
- The potential upside of manipulating consensus votes provides strong financial incentive.

---

### Recommended Mitigation

Register each genesis validator's BLS key hash in `usedBLSPubkeys` within the constructor initialization loop, mirroring the behavior of `_recordStaked()`:

```solidity
constructor(...) {
    for (uint256 i; i < initialValidators_.length; ++i) {
        ValidatorInfo memory currentValidator = initialValidators_[i];

        if (currentValidator.blsPubkey.length != 96) {
            revert InvalidBLSPubkey();
        }

        // ✅ FIX: Register the genesis validator's BLS key as used,
        //         consistent with how _recordStaked() handles all subsequent validators.
        //         This closes the gap between genesis initialization and runtime registration.
        usedBLSPubkeys[keccak256(currentValidator.blsPubkey)] = true;

        validators[currentValidator.validatorAddress] = currentValidator;
    }
}
```

This single-line addition ensures the `usedBLSPubkeys` mapping is fully populated from genesis, making the uniqueness invariant hold for the entire validator set throughout the contract's lifetime.

---

## [L-1] Unbounded Validator Enumeration Leading to DoS in Critical Protocol Functions

### Finding Metadata

| Property | Detail |
|:---------|:-------|
| **Severity** | 🔵 Low |
| **Category** | Gas Exhaustion — Unbounded Loop / Missing Supply Cap |
| **Contract** | `ConsensusRegistry` |
| **Functions** | `_getValidators()`, `mint()` |

---

### Summary

The `_getValidators()` function allocates a memory array sized by `totalSupply()` and iterates through every element unconditionally. The `mint()` function that controls `totalSupply()` enforces no upper bound on the number of validators. As the validator set grows, `_getValidators()` will eventually consume more gas than a single block allows, permanently DoS-ing all protocol functions that depend on it — including `concludeEpoch()`, `beginExit()`, and validator queue updates.

---

### Vulnerability Details

#### Root Cause

`_getValidators()` performs a full linear scan of all minted ConsensusNFTs on every call. Because `mint()` imposes no cap on `totalSupply()`, the loop is unbounded by design assumption rather than by code enforcement. The assumption — documented in an inline comment — cannot be relied upon as a security boundary.

#### Code Evidence

```solidity
function _getValidators(ValidatorStatus status) internal view returns (ValidatorInfo[] memory) {
    // ❌ Array sized by totalSupply() — grows with every mint(), no upper bound enforced
    ValidatorInfo[] memory validatorsMatched = new ValidatorInfo[](totalSupply());
    uint256 numMatches;

    // ❌ Iterates over every validator — O(n) gas cost with no circuit breaker
    for (uint256 i; i < validatorsMatched.length; ++i) {
        address validatorAddress = _getAddress(tokenByIndex(i));
        ValidatorInfo storage current = validators[validatorAddress];
        // Processing logic...
    }
    // ...
}
```

The contract contains the following inline assumption, which substitutes documentation for enforcement:

```solidity
// @dev There are ~1000 total MNOs in the world so SLOAD loops should not run out of gas.
```

The `mint()` function that controls supply has no corresponding cap:

```solidity
// ❌ No MAX_VALIDATORS check — totalSupply() is unbounded
function mint(address validatorAddress) external override onlyOwner {
    if (balanceOf(validatorAddress) != 0 || isRetired(validatorAddress)) {
        revert AlreadyDefined(validatorAddress);
    }
    _mint(validatorAddress, _getTokenId(validatorAddress));
}
```

#### Scaling Scenario

| Assumption | Validators | Risk |
|:-----------|:----------:|:----:|
| 1 validator per MNO, 1,000 MNOs | ~1,000 | Within limits (per comment) |
| 5 validators per MNO, 1,000 MNOs | ~5,000 | High gas consumption |
| Multi-chain expansion, redundant nodes | 10,000+ | Exceeds block gas limit → DoS |

---

### Impact

**Severity: LOW**

- **Protocol Halt** — `concludeEpoch()`, `beginExit()`, and all functions internally calling `_getValidators()` will revert once the validator count exceeds the block gas limit, rendering core consensus operations inoperable.
- **Unrecoverable Without Hard Fork** — If the validator set grows beyond the limit with no paginated fallback, the only recovery path may be a protocol upgrade or network hard fork.
- **Compounding Growth** — Network adoption and validator redundancy naturally increase the validator count over time, making this a latent risk that increases monotonically.

---

### Likelihood

**Likelihood: LOW**

- The immediate risk is low given current MNO count assumptions.
- However, the absence of a hard cap means the vulnerability manifests as an inevitable outcome of network growth rather than an attack — it is a time-bomb, not an edge case.
- As the Telcoin Platform scales, validator count growth is the expected, desired behavior — making the DoS condition a natural consequence of success.

---

### Recommended Mitigation

Three complementary mitigations should be applied in combination:

**1. Enforce a hard cap on `totalSupply()` at the mint level:**

```solidity
// Add to ConsensusRegistry
uint256 public constant MAX_VALIDATORS = 2000; // Tunable based on block gas analysis

function mint(address validatorAddress) external override onlyOwner {
    if (balanceOf(validatorAddress) != 0 || isRetired(validatorAddress)) {
        revert AlreadyDefined(validatorAddress);
    }

    // ✅ FIX: Enforce a hard cap to keep _getValidators() within safe gas bounds
    if (totalSupply() >= MAX_VALIDATORS) {
        revert MaxValidatorsReached();
    }

    _mint(validatorAddress, _getTokenId(validatorAddress));
}
```

**2. Add pagination support to `_getValidators()`:**

```solidity
/// @notice Paginated variant of _getValidators to support large validator sets.
/// @param status     The validator status to filter by.
/// @param startIdx   The index to begin iteration from.
/// @param count      The maximum number of entries to return per call.
/// @return results   The matched validators in this page.
/// @return nextIdx   The next start index (0 if iteration is complete).
function _getValidators(
    ValidatorStatus status,
    uint256 startIdx,
    uint256 count
) internal view returns (ValidatorInfo[] memory results, uint256 nextIdx) {
    uint256 total  = totalSupply();
    uint256 endIdx = startIdx + count > total ? total : startIdx + count;

    results = new ValidatorInfo[](count);
    uint256 numMatches;

    for (uint256 i = startIdx; i < endIdx; ++i) {
        // Existing validator processing logic...
    }

    return (results, endIdx >= total ? 0 : endIdx);
}
```

**3. For operations requiring the full validator set, use multi-transaction batch processing:**

```solidity
struct ProcessingState {
    uint256 nextIdx;
    bool    isProcessing;
}

mapping(bytes32 => ProcessingState) public operationState;

/// @notice Processes validators in safe-sized batches across multiple transactions.
function processValidatorsInBatches(bytes32 operationId, uint256 batchSize) external {
    ProcessingState storage state = operationState[operationId];

    (ValidatorInfo[] memory batch, uint256 nextIdx) = _getValidators(
        ValidatorStatus.Active,
        state.nextIdx,
        batchSize
    );

    _processBatch(operationId, batch);

    state.nextIdx     = nextIdx;
    state.isProcessing = nextIdx != 0;
}
```

---

## [L-2] Double-Counting Committee Size Reduction After Validator Ejection

### Finding Metadata

| Property | Detail |
|:---------|:-------|
| **Severity** | 🔵 Low |
| **Category** | Logic Error — Incorrect State Read After Mutation |
| **Contract** | `ConsensusRegistry` |
| **Functions** | `_ejectFromCommittees()`, `_eject()` |

---

### Summary

The `_ejectFromCommittees()` function calculates post-ejection committee size by reading `currentCommittee.length` after `_eject()` has already decremented it via `array.pop()`, then subtracting 1 a second time. This double-decrement produces a committee size value one lower than the actual post-ejection size. For committees of size 1, this triggers an arithmetic underflow revert in Solidity 0.8, silently blocking legitimate validator ejections rather than surfacing a clear `InvalidCommitteeSize` error.

---

### Vulnerability Details

#### Root Cause

`_eject()` modifies the committee array **in storage** by calling `array.pop()`, which immediately decrements `committee.length`. The calling function `_ejectFromCommittees()` then reads the already-decremented `currentCommittee.length` and subtracts 1 again in the `ejected == true` branch, computing a size that is 1 less than the true post-ejection length.

#### Execution Trace

```
_ejectFromCommittees()
  │
  ├─► _eject(currentCommittee, validatorAddress)
  │     └─► committee.pop()          // ← storage mutated: length = originalLength - 1
  │     └─► returns true (ejected)
  │
  ├─► committeeSize = ejected
  │       ? currentCommittee.length - 1   // ❌ Reads (originalLength - 1), then subtracts 1 again
  │       : currentCommittee.length       //    Result = originalLength - 2  (off by 1)
  │
  └─► _checkCommitteeSize(numEligible, committeeSize)
        └─► Validates against an INCORRECT size value
```

#### Code Evidence

```solidity
function _ejectFromCommittees(address validatorAddress, uint256 numEligible) internal {
    // ...
    // Step 1: _eject() runs and pops the validator → currentCommittee.length is now originalLength - 1
    bool ejected = _eject(currentCommittee, validatorAddress);

    // Step 2: ❌ Double-decrement — length was already reduced by _eject()
    uint256 committeeSize = ejected
        ? currentCommittee.length - 1  // Reads (originalLength - 1), subtracts 1 again → originalLength - 2
        : currentCommittee.length;

    _checkCommitteeSize(numEligible, committeeSize); // Validates against wrong value
}
```

```solidity
function _eject(address[] storage committee, address validatorAddress) internal returns (bool) {
    // ...
    if (committee[i] == validatorAddress) {
        committee[i] = committee[len - 1];
        committee.pop(); // ← This modifies committee.length in storage immediately
        return true;
    }
    // ...
}
```

#### Edge Case: Committee of Size 1

| Step | `committee.length` | `committeeSize` Calculation |
|:-----|:-----------------:|:---------------------------|
| Before `_eject()` | 1 | — |
| After `_eject()` (pop) | 0 | — |
| `committeeSize = 0 - 1` | — | **Arithmetic underflow → revert** |

The transaction reverts with a generic arithmetic error rather than the protocol-defined `InvalidCommitteeSize` revert, obscuring the true cause and complicating incident response.

---

### Impact

**Severity: LOW**

- **Incorrect Size Validation** — `_checkCommitteeSize` evaluates against a committee size that is 1 less than actual, potentially blocking legitimate ejections or passing invalid ones depending on boundary conditions.
- **Opaque Failure Mode** — For minimum-size committees, the underflow revert masks the true error, making debugging and monitoring significantly harder.
- **Consensus Risk** — If the validation logic were ever bypassed or refactored without fixing the root cause, it could allow zero-sized committees — a state that would halt network consensus.

---

### Likelihood

**Likelihood: LOW**

- Triggered specifically when ejecting validators from small committees under governance-initiated conditions.
- Requires a small committee size and an active ejection call — a plausible but infrequent combination in a permissioned system.
- The underflow protection in Solidity 0.8 prevents silent corruption, limiting immediate impact to operational disruption rather than state corruption.

---

### Recommended Mitigation

Restructure `_ejectFromCommittees()` to compute the expected post-ejection committee size **before** calling `_eject()`, when `committee.length` still reflects the current (pre-mutation) state:

```solidity
function _ejectFromCommittees(address validatorAddress, uint256 numEligible) internal {
    uint32 current             = currentEpoch;
    uint8  currentEpochPointer = epochPointer;
    address[] storage currentCommittee =
        _getRecentEpochInfo(current, current, currentEpochPointer).committee;

    // ✅ Step 1: Determine membership BEFORE modifying state
    bool validatorInCommittee = false;
    for (uint256 i; i < currentCommittee.length; i++) {
        if (currentCommittee[i] == validatorAddress) {
            validatorInCommittee = true;
            break;
        }
    }

    // ✅ Step 2: Compute the expected post-ejection size using the CURRENT (unmodified) length
    //            This is accurate because committee.length has not yet been decremented
    uint256 committeeSize = validatorInCommittee
        ? currentCommittee.length - 1
        : currentCommittee.length;

    // ✅ Step 3: Validate BEFORE mutating state — fails fast with a clear error
    _checkCommitteeSize(numEligible, committeeSize);

    // ✅ Step 4: Only now perform the actual ejection
    bool ejected = _eject(currentCommittee, validatorAddress);

    // Continue with next/subsequent committee handling...
}
```

This check-effects-interactions ordering ensures that size validation always operates on accurate pre-mutation data, eliminating both the double-decrement and the underflow risk.

---

*Findings by **LØrdRevert** | Telcoin Network Contest · Cantina · June–July 2025*