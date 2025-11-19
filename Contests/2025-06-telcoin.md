# Telcoin-network 
**Telcoin network Contest** | *Telcoin Network is the EVM layer 1 blockchain for the Telcoin Platform* | Jun 17, 2025 → Jul 15, 2025 on [Cantina](https://cantina.xyz/code/26d5255b-6f68-46cf-be55-81dd565d9d16/overview)

## My Finding Summary 
| ID | Title | Severity |
|:-:|:------|:--------:|
| [L-1](#l-1-unbounded-validator-enumeration-leading-to-dos-in-critical-protocol-functions) | Unbounded Validator Enumeration Leading to DOS in Critical Protocol Functions | LOW |
| [L-2](#l-2-double-counting-committee-size-reduction-after-validator-ejection) | Double-Counting Committee Size Reduction After Validator Ejection | LOW |
| [M-1](#m-1-bls-public-key-collision-in-genesis-validator-registration) | BLS Public Key Collision in Genesis Validator Registration | MEDIUM |

---


## [L-1] Unbounded Validator Enumeration Leading to DOS in Critical Protocol Functions

## Summary 
The `_getValidators` function creates an unbounded array sized by totalSupply() and performs unbounded iteration, which can lead to a Denial of Service when validator count exceeds expected limits.

## Finding Description
`_getValidators` that iterates through all validators in the system. This function creates a memory array sized by the total supply of ConsensusNFTs:

```solidity
function _getValidators(ValidatorStatus status) internal view returns (ValidatorInfo[] memory) {
    ValidatorInfo[] memory validatorsMatched = new ValidatorInfo[]((totalSupply()));
    uint256 numMatches;

    for (uint256 i; i < validatorsMatched.length; ++i) {
        address validatorAddress = _getAddress(tokenByIndex(i));
        ValidatorInfo storage current = validators[validatorAddress];
        // Processing logic...
    }
    // ...
}
```
The contract contains a comment stating: @dev There are ~1000 total MNOs in the world soSLOADloops should not run out of gas. However, the contract does not enforce any limit on the number of validators that can be minted. Each MNO could potentially operate multiple validators, significantly exceeding the expected ~1,000 count.

## Impact Explanation
This vulnerability can lead to a complete failure of critical system functions when the validator count grows too large:
- Functions that call _getValidators() will exceed block gas limits
- Core protocol operations like concludeEpoch(), beginExit(), and validator queue updates would fail
- Validators would be unable to exit the system
- The protocol could become permanently stuck, requiring a hard fork to recover

## Likelihood Explanation
This vulnerability is highly likely to manifest over time because:
- The mint function has no cap: function mint(address validatorAddress) external override onlyOwner
- Each MNO might operate multiple validators for redundancy or scaling
- As the network grows in adoption, more validators will join
- Even with just 5 validators per MNO, the 1,000 MNO assumption would result in 5,000 validators

## Recommendation
- Implement a hard cap on the total number of validators:
```solidity
// Add to ConsensusRegistry
uint256 public constant MAX_VALIDATORS = 2000; // Define a safe upper limit

function mint(address validatorAddress) external override onlyOwner {
    // validators may only possess one token and `validatorAddress` cannot be reused
    if (balanceOf(validatorAddress) != 0 || isRetired(validatorAddress)) {
        revert AlreadyDefined(validatorAddress);
    }
    
    // Add check for maximum validator count
    if (totalSupply() >= MAX_VALIDATORS) {
        revert MaxValidatorsReached();
    }
    
    // issue the ConsensusNFT
    _mint(validatorAddress, _getTokenId(validatorAddress));
}
```
- Implement pagination for the `_getValidators` function to process validators in batches:
```solidity
function _getValidators(ValidatorStatus status, uint256 startIdx, uint256 count) 
    internal view returns (ValidatorInfo[] memory, uint256 nextIdx) {
    uint256 total = totalSupply();
    uint256 endIdx = startIdx + count > total ? total : startIdx + count;
    
    ValidatorInfo[] memory validatorsMatched = new ValidatorInfo[](count);
    uint256 numMatches;
    
    for (uint256 i = startIdx; i < endIdx; ++i) {
        // Existing validator processing logic
        // ...
    }
    
    // Return both the results and the next index to process
    return (validatorsMatched, endIdx >= total ? 0 : endIdx);
}
```
- For operations that need all validators, implement multi-transaction processing:
```solidity 
// Track processing state for operations requiring all validators
struct ProcessingState {
    uint256 nextIdx;
    bool isProcessing;
    // Other state needed for the operation
}

mapping(bytes32 => ProcessingState) public operationState;

function processValidatorsInBatches(bytes32 operationId, uint256 batchSize) external {
    ProcessingState storage state = operationState[operationId];
    
    // Get next batch
    (ValidatorInfo[] memory batch, uint256 nextIdx) = _getValidators(
        ValidatorStatus.Active, 
        state.nextIdx, 
        batchSize
    );
    
    // Process the batch
    _processBatch(operationId, batch);
    
    // Update state for next call
    state.nextIdx = nextIdx;
    state.isProcessing = nextIdx != 0;
}
```

## [L-2] Double-Counting Committee Size Reduction After Validator Ejection

## Summary
The `_ejectFromCommittees` function in `ConsensusRegistry` incorrectly calculates committee size after ejection, potentially allowing invalid committee sizes including zero-sized committees that would halt network consensus.

## Finding Description
In `ConsensusRegistry.sol`, the `_ejectFromCommittees` function performs validator ejection before checking if the resulting committee size is valid
```solidity
function _ejectFromCommittees(address validatorAddress, uint256 numEligible) internal {
    // ...
    bool ejected = _eject(currentCommittee, validatorAddress);
    uint256 committeeSize = ejected ? currentCommittee.length - 1 : currentCommittee.length;
    _checkCommitteeSize(numEligible, committeeSize);
    // ...
}
```
The issue arises because `_eject()` already modifies the committee array in storage:
```solidity 
function _eject(address[] storage committee, address validatorAddress) internal returns (bool) {
    // ...
    if (committee[i] == validatorAddress) {
        committee[i] = committee[len - 1];
        committee.pop(); // This reduces committee.length by 1
        return true;
    }
    // ...
}
```
When calculating `committeeSize` after ejection:
- If ejected is true, currentCommittee.length has already been decreased by 1
- Then it incorrectly subtracts 1 again with currentCommittee.length - 1
- This effectively double-counts the ejection, calculating a committee size that's smaller than the actual one

With a committee of size 1, this could result in:
- Actual size after ejection: 0
- Calculated size: -1 (which would underflow in Solidity 0.8)
- Due to the underflow protection in Solidity 0.8, the transaction would revert with an arithmetic error before reaching the size check

## Impact Explanation
- It disrupts the proper enforcement of committee size constraints
- With Solidity 0.8's underflow protection, it causes transactions to revert with unexpected errors rather than clear InvalidCommitteeSize errors
- This could prevent legitimate validator ejections when needed for security or performance reasons
- In extreme cases, if the validation were bypassed, it could allow empty committees that would halt network consensus entirely

The proper function of commitees is essential to the network's consensus mechanism 

## Likelihood Explanation
- The issue is triggered when ejecting validators from small committees
- It requires a specific set of conditions to manifest; A small committee; Governance calling burn() or equivalent functions to eject validators
- Given the permissioned nature of the system, these conditions are plausible but not frequent

## Recommendation
Reorder operations to check committee size constraints before modifying state:
```solidity 
function _ejectFromCommittees(address validatorAddress, uint256 numEligible) internal {
    uint32 current = currentEpoch;
    uint8 currentEpochPointer = epochPointer;
    address[] storage currentCommittee = _getRecentEpochInfo(current, current, currentEpochPointer).committee;
    
    // Pre-check if validator is in committee
    bool validatorInCommittee = false;
    for (uint256 i; i < currentCommittee.length; i++) {
        if (currentCommittee[i] == validatorAddress) {
            validatorInCommittee = true;
            break;
        }
    }
    
    // Calculate what committee size would be after ejection
    uint256 committeeSize = validatorInCommittee ? currentCommittee.length - 1 : currentCommittee.length;
    // Validate before modifying state
    _checkCommitteeSize(numEligible, committeeSize);
    
    // Only now perform the actual ejection
    bool ejected = _eject(currentCommittee, validatorAddress);
    
    // Similar pre-checks and validations for next and subsequent committees
    // ...
}
```

## [M-1] BLS Public Key Collision in Genesis Validator Registration
## Summary 
The `ConsensusRegistry` contract fails to register the BLS public keys of initial validators in the usedBLSPubkeys mapping, allowing attackers to register new validators with duplicate BLS keys.

## Finding Description
In the `ConsensusRegistry` contract, the `_recordStaked` function checks for duplicate BLS public keys before registering a new validator:
```solidity 
function _recordStaked(...) internal {
    bytes32 blsPubkeyHash = keccak256(blsPubkey);
    if (usedBLSPubkeys[blsPubkeyHash]) revert DuplicateBLSPubkey();
    usedBLSPubkeys[blsPubkeyHash] = true;
    // ...
}
```
However, in the constructor, when initializing genesis validators, their BLS public keys are never registered in the `usedBLSPubkeys` mapping:
```solidity 
constructor(...) {
    // ...
    for (uint256 i; i < initialValidators_.length; ++i) {
        ValidatorInfo memory currentValidator = initialValidators_[i];
        // Checks BLS key length but doesn't register it as used
        if (currentValidator.blsPubkey.length != 96) {
            revert InvalidBLSPubkey();
        }
        // ...
        validators[currentValidator.validatorAddress] = currentValidator;
        // No registration in usedBLSPubkeys here
    }
}
```
This oversight breaks a fundamental security guarantee of the consensus protocol that requires BLS keys to be unique. An attacker could stake using a BLS public key identical to one of the genesis validators, allowing them to sign with the same key.

## Impact Explanation

- It allows impersonation of genesis validators' signatures
- It enables equivocation attacks (same key signing conflicting messages)
- It could lead to consensus failures as validators with identical BLS keys may create conflicting votes
- The protocol's security model assumes unique signing keys, which this vulnerability violates

The consensus mechanism requires each validator to have a unique BLS public key to maintain proper accountability and prevent signature reuse.

## Likelihood Explanation
- The vulnerability is present from deployment and doesn't require complex conditions to exploit
- An attacker only needs to know the BLS public key of a genesis validator
- The BLS public keys of initial validators may be public information in a transparent blockchain network
- The potential rewards of manipulating consensus votes are significant

## Recommendation
Add the following line to the constructor's initialization loop to register the initial validators' BLS public keys:
```solidity
constructor(...) {
    // ...
    for (uint256 i; i < initialValidators_.length; ++i) {
        ValidatorInfo memory currentValidator = initialValidators_[i];
        // ...
        
        // Add this line to fix the issue
        usedBLSPubkeys[keccak256(currentValidator.blsPubkey)] = true;
        
        validators[currentValidator.validatorAddress] = currentValidator;
        // ...
    }
}
```

This ensures all BLS public keys, including those of genesis validators, are properly tracked as used, preserving the uniqueness requirement for signing keys.





















