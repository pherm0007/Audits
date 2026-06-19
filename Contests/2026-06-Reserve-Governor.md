# Reserve Governor — Security Audit Findings

## Contest Metadata

| Property | Detail |
|:---------|:-------|
| **Contest** | Reserve Governor |
| **Protocol** | Hybrid optimistic / pessimistic governance system for the Reserve Protocol |
| **Platform** | Cantina |
| **Duration** | Apr 30, 2026 → May 10, 2026 |
| **Contest Link** | [cantina.xyz/code/980a5976...](https://cantina.xyz/code/980a5976-9a7d-4014-b2e1-c248b4c6fa44/overview) |

---

## Finding Summary

| ID | Title | Severity |
|:--:|:------|:--------:|
| [M-1](#m-1-optimistic-veto-weight-omitted-on-plain-erc4626-deposit--mint) | Optimistic Veto Weight Omitted on Plain ERC4626 `deposit()` / `mint()` | 🟡 Medium |

---

## [M-1] Optimistic Veto Weight Omitted on Plain ERC4626 `deposit()` / `mint()`

### Finding Metadata

| Property | Detail |
|:---------|:-------|
| **Severity** | 🟡 Medium |
| **Category** | Accounting Invariant Violation — Checkpoint / Delegation Asymmetry |
| **Contracts** | `StakingVault`, `ReserveOptimisticGovernor` |
| **Functions** | `StakingVault._update()`, `_moveOptimisticDelegateVotes()`, `ReserveOptimisticGovernor._castVote()` |

---

### Summary

Shares minted through the standard ERC4626 `deposit()` / `mint()` path do not update optimistic vote checkpoints when the receiver has never set an optimistic delegatee (`optimisticDelegates(receiver) == address(0)`). This occurs because `_moveOptimisticDelegateVotes(address(0), address(0), amount)` hits an early-return guard (`from == to`) and performs no write.

The result is a permanent asymmetry: `getPastTotalSupply` — used as the veto threshold **denominator** — grows on every mint via the standard ERC20Votes path, while `getPastOptimisticVotes` — used as the veto **numerator** — remains zero for plain depositors. Stakeholders who deposit via standard ERC4626 paths hold economic stake that raises the absolute veto bar without contributing any vetoing power, making optimistic proposals systematically easier to execute than the nominal veto percentage implies.

---

### Vulnerability Details

#### Root Cause

On mint, `_update(address(0), receiver, shares)` calls:

```
_moveOptimisticDelegateVotes(optimisticDelegatees[address(0)], optimisticDelegatees[receiver], amount)
```

For a receiver who has never called `delegateOptimistic()` or `depositAndDelegate()`, both arguments resolve to `address(0)`. The function's early-return guard (`from == to`) fires immediately, and no optimistic checkpoint is written. The ERC20Votes total-supply checkpoint is, however, updated unconditionally — creating the denominator / numerator split.

#### Affected Components

| Component | Role |
|:----------|:-----|
| `StakingVault._update()` | Triggers both ERC20Votes and optimistic checkpoint updates |
| `_moveOptimisticDelegateVotes()` | Updates optimistic checkpoints — silently no-ops on `address(0) → address(0)` |
| `ERC4626.deposit()` / `mint()` | Standard entry point; calls `_update(address(0), receiver, shares)` |
| `ReserveOptimisticGovernor._castVote()` | Reads `getPastOptimisticVotes()` for veto weight (Against) |
| `token().getPastTotalSupply()` | Veto threshold denominator — updated by standard ERC20Votes on every mint |

#### The Core Asymmetry

The following table shows exactly which checkpoints are written depending on which deposit path is used:

| Deposit Path | `getPastTotalSupply` (Denominator) | `getPastOptimisticVotes` (Numerator) |
|:-------------|:---------------------------------:|:------------------------------------:|
| `depositAndDelegate()` | ✅ Updated | ✅ Updated |
| `deposit()` + `delegateOptimistic()` | ✅ Updated | ✅ Updated |
| `deposit()` alone (no optimistic delegate set) | ✅ Updated | ❌ **Not updated** |

#### Execution Trace

```
ERC4626.deposit(STAKE, receiver)
  └─► StakingVault._update(address(0), receiver, STAKE)
        │
        ├─► ERC20VotesUpgradeable._update(...)          // ✅ Writes total-supply checkpoint
        │     └─► getPastTotalSupply(snapshot) += STAKE  //    Veto denominator grows
        │
        └─► _moveOptimisticDelegateVotes(
                  optimisticDelegatees[address(0)],      // = address(0)
                  optimisticDelegatees[receiver],         // = address(0) (never delegated)
                  STAKE
              )
              └─► from == to (address(0) == address(0)) → EARLY RETURN ❌
                    getPastOptimisticVotes(receiver, snapshot) remains 0
                    Veto numerator does NOT grow
```

#### Broken Invariant

> **Expected:** A stakeholder's economic stake (reflected in `getPastTotalSupply`) is proportionally convertible into veto voting power via `castVote(Against)`.
>
> **Actual:** Stake deposited via plain ERC4626 paths raises the absolute veto threshold without granting any veto power to the depositor. The gap grows with adoption of integrations, routers, or UX flows that use `deposit()` without a subsequent `delegateOptimistic()` call.

#### Documentation Ambiguity

The protocol README describes the veto window as open to "any token holder," which a reasonable reader interprets as share ownership being sufficient for veto participation. The actual requirement is non-zero optimistic checkpoints, which requires an additional explicit delegation step. This gap between documented and implemented behavior is a secondary surface of the same issue.

---

### Impact

**Severity: MEDIUM** *(with a plausible High reading under rubrics that heavily weight fast-path bypass safety)*

- **Veto Power Dilution** — Every plain `deposit()` with no optimistic delegation inflates the total supply denominator without adding to the optimistic numerator. As undelegated stake accumulates, the effective Against weight needed to reach the veto threshold grows in absolute terms while the pool of realizable veto power stagnates. Optimistic proposals become progressively easier to pass than the nominal veto percentage suggests.
- **Silent Individual Lockout** — A large stakeholder who deposits via a standard ERC4626 integration (router, aggregator, or direct `deposit()` call) holds full economic stake but contributes zero veto weight. They cannot influence fast-path governance until they discover and execute the additional `delegateOptimistic()` transaction.
- **No Direct Asset Theft** — This finding does not enable permissionless fund draining or direct vault exploitation.
- **Scope Note** — Programs that treat optimistic veto bypass as a core economic safety guarantee may rate this High; programs that treat explicit dual delegation as intentional design may cap at Medium.

---

### Likelihood

**Severity: MEDIUM** *(adoption-dependent)*

Likelihood **increases** when:
- Integrations and aggregators default to the standard ERC4626 `deposit()` / `mint()` interface.
- Generic staking routers omit `depositAndDelegate()` in their callpaths.
- Front-end UX does not prompt users to call `delegateOptimistic()` after depositing.

Likelihood **decreases** when:
- All stake enters exclusively through `depositAndDelegate()`.
- Off-chain processes mandate a `delegateOptimistic(self)` transaction after every deposit.
- Protocol documentation is corrected and integration guides are updated accordingly.

---

### Proof of Concept

The following Foundry test suite contains two complementary tests:

- **Test 1** demonstrates the bug: a plain depositor holds 100% of recorded supply but contributes zero Against weight during a veto vote.
- **Test 2** demonstrates the fix: the identical depositor gains full veto weight after calling `delegateOptimistic(self)`.

```
Run: forge test --match-contract OptimisticVetoPlainDepositPoC -vv
```

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { IERC20 }         from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { IERC20Metadata } from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";

import { OptimisticSelectorRegistry }               from "@governance/OptimisticSelectorRegistry.sol";
import { ReserveOptimisticGovernor }                from "@governance/ReserveOptimisticGovernor.sol";
import { TimelockControllerOptimistic }             from "@governance/TimelockControllerOptimistic.sol";
import { IReserveOptimisticGovernorDeployer }       from "@interfaces/IDeployer.sol";
import { IOptimisticSelectorRegistry }              from "@interfaces/IOptimisticSelectorRegistry.sol";
import { IReserveOptimisticGovernor }               from "@interfaces/IReserveOptimisticGovernor.sol";
import { ReserveOptimisticGovernorDeployer }        from "@src/Deployer.sol";
import { Guardian }                                  from "@src/Guardian.sol";
import { ReserveOptimisticGovernanceVersionRegistry } from "@src/VersionRegistry.sol";
import { RewardTokenRegistry }                      from "@staking/RewardTokenRegistry.sol";
import { StakingVault }                              from "@staking/StakingVault.sol";
import { MockERC20 }                                from "@mocks/MockERC20.sol";
import { MockRoleRegistry }                         from "@mocks/MockRoleRegistry.sol";

import { Test } from "forge-std/Test.sol";

contract OptimisticVetoPlainDepositPoC is Test {

    MockERC20                     internal underlying;
    StakingVault                  internal stakingVault;
    ReserveOptimisticGovernor     internal governor;
    TimelockControllerOptimistic  internal timelock;

    address internal guardianAddr              = makeAddr("guardian");
    address internal optimisticGuardianManager = makeAddr("optimisticGuardianManager");
    address internal optimisticGuardian        = makeAddr("optimisticGuardian");
    address internal optimisticProposer        = makeAddr("optimisticProposer");
    address internal alice                     = makeAddr("alice");
    address internal plainHolder               = makeAddr("plainHolder");

    // plainHolder deposits 800,000 tokens via plain deposit() — 100% of supply
    uint256 internal constant STAKE           = 800_000e18;

    // Governance parameters
    uint48  internal constant VETO_DELAY     = 1 hours;
    uint32  internal constant VETO_PERIOD    = 2 hours;
    uint256 internal constant VETO_THRESHOLD = 0.2e18; // 20% of total supply required to veto

    // ─────────────────────────────────────────────────────────────────────────
    // Setup: Deploy the full governance stack
    // ─────────────────────────────────────────────────────────────────────────

    function setUp() public {
        underlying = new MockERC20("Underlying Token", "UNDL");

        MockRoleRegistry roleRegistry = new MockRoleRegistry(address(this));
        ReserveOptimisticGovernanceVersionRegistry versionRegistry =
            new ReserveOptimisticGovernanceVersionRegistry(roleRegistry);
        RewardTokenRegistry rewardTokenRegistry = new RewardTokenRegistry(roleRegistry);

        StakingVault                     stakingVaultImpl = new StakingVault();
        ReserveOptimisticGovernor        governorImpl     = new ReserveOptimisticGovernor();
        TimelockControllerOptimistic     timelockImpl     = new TimelockControllerOptimistic();
        OptimisticSelectorRegistry       registryImpl     = new OptimisticSelectorRegistry();

        address[] memory optimisticGuardians = new address[](1);
        optimisticGuardians[0] = optimisticGuardian;

        Guardian guardianContract = new Guardian(
            guardianAddr, optimisticGuardianManager, optimisticGuardians
        );

        ReserveOptimisticGovernorDeployer deployer = new ReserveOptimisticGovernorDeployer(
            address(versionRegistry),
            address(rewardTokenRegistry),
            address(guardianContract),
            address(stakingVaultImpl),
            address(governorImpl),
            address(timelockImpl),
            address(registryImpl)
        );
        versionRegistry.registerVersion(deployer);

        address[] memory optimisticProposers = new address[](1);
        optimisticProposers[0] = optimisticProposer;

        bytes4[] memory transferSelectors = new bytes4[](1);
        transferSelectors[0] = IERC20.transfer.selector;

        IOptimisticSelectorRegistry.SelectorData[] memory selectorData =
            new IOptimisticSelectorRegistry.SelectorData[](1);
        selectorData[0] = IOptimisticSelectorRegistry.SelectorData(
            address(underlying), transferSelectors
        );

        IReserveOptimisticGovernorDeployer.BaseDeploymentParams memory baseParams =
            IReserveOptimisticGovernorDeployer.BaseDeploymentParams({
                optimisticParams: IReserveOptimisticGovernor.OptimisticGovernanceParams({
                    vetoDelay:     VETO_DELAY,
                    vetoPeriod:    VETO_PERIOD,
                    vetoThreshold: VETO_THRESHOLD
                }),
                standardParams: IReserveOptimisticGovernor.StandardGovernanceParams({
                    votingDelay:       1 days,
                    votingPeriod:      1 weeks,
                    voteExtension:     1 days,
                    proposalThreshold: 0.01e18,
                    quorumNumerator:   0.1e18
                }),
                selectorData:              selectorData,
                optimisticProposers:       optimisticProposers,
                additionalGuardians:       new address[](0),
                timelockDelay:             2 days,
                proposalThrottleCapacity:  12
            });

        IReserveOptimisticGovernorDeployer.NewStakingVaultParams memory newStakingVaultParams =
            IReserveOptimisticGovernorDeployer.NewStakingVaultParams({
                underlying:       IERC20Metadata(address(underlying)),
                rewardTokens:     new address[](0),
                rewardHalfLife:   1 days,
                unstakingDelay:   0
            });

        (address stakingVaultAddr, address governorAddr, address timelockAddr,) =
            deployer.deployWithNewStakingVault(baseParams, newStakingVaultParams, bytes32(0));

        stakingVault = StakingVault(stakingVaultAddr);
        governor     = ReserveOptimisticGovernor(payable(governorAddr));
        timelock     = TimelockControllerOptimistic(payable(timelockAddr));

        vm.warp(block.timestamp + 12 hours);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Test 1 — BUG DEMONSTRATION
    //
    // plainHolder deposits 800,000 tokens via plain ERC4626 deposit().
    //   • Total supply at snapshot = 800,000   → veto denominator = 800,000
    //   • Optimistic votes at snapshot = 0      → veto numerator   = 0
    //   • castVote(Against) records 0 weight    → veto cannot be reached
    //   • Holder owns 100% of economic supply yet has zero veto power.
    // ─────────────────────────────────────────────────────────────────────────

    function test_PoC_plainDeposit_zeroOptimisticVetoWeight_despiteFullStake() public {
        // ── Step 1: Deposit via plain ERC4626 (no optimistic delegation) ──────
        underlying.mint(plainHolder, STAKE);

        vm.startPrank(plainHolder);
        underlying.approve(address(stakingVault), STAKE);
        stakingVault.deposit(STAKE, plainHolder);
        // Intentionally no call to delegateOptimistic() here
        vm.stopPrank();

        // Confirm: shares received, optimistic delegatee is still address(0)
        assertEq(stakingVault.balanceOf(plainHolder), STAKE, "holder has vault shares");
        assertEq(
            stakingVault.optimisticDelegates(plainHolder),
            address(0),
            "never called delegateOptimistic — delegatee remains address(0)"
        );

        // ── Step 2: Submit an optimistic proposal ─────────────────────────────
        underlying.mint(address(timelock), 1_000e18);

        (address[] memory targets, uint256[] memory values, bytes[] memory calldatas) =
            _singleCall(
                address(underlying),
                0,
                abi.encodeCall(IERC20.transfer, (alice, 1_000e18))
            );

        vm.prank(optimisticProposer);
        uint256 proposalId = governor.proposeOptimistic(
            targets, values, calldatas, "PoC optimistic transfer"
        );

        // ── Step 3: Advance past snapshot ────────────────────────────────────
        uint256 snapshot = governor.proposalSnapshot(proposalId);
        vm.warp(snapshot + 1);

        // ── Step 4: Verify the denominator/numerator split ────────────────────
        //
        //   Total supply checkpoint: updated on mint via ERC20Votes path ✅
        //   Optimistic votes:        never written (address(0)→address(0) no-op) ❌
        //
        assertEq(
            stakingVault.getPastTotalSupply(snapshot),
            STAKE,
            "PoC: total supply at snapshot includes plain deposit (denominator grew)"
        );
        assertEq(
            stakingVault.getPastOptimisticVotes(plainHolder, snapshot),
            0,
            "PoC: optimistic checkpoint is zero — no delegate votes were ever moved"
        );

        // ── Step 5: Cast Against vote — contributes nothing ───────────────────
        vm.prank(plainHolder);
        governor.castVote(proposalId, 0); // 0 = Against

        (uint256 againstVotes, uint256 forVotes, uint256 abstainVotes) =
            governor.proposalVotes(proposalId);

        // ⚠️ CRITICAL: holder owns 100% of supply but Against tally is still 0
        assertEq(againstVotes, 0,  "PoC: Against tally unchanged — governor used optimistic weight only");
        assertEq(forVotes,     0);
        assertEq(abstainVotes, 0);

        // ── Step 6: Confirm veto threshold is unreachable ─────────────────────
        uint256 vetoThresholdTok =
            (VETO_THRESHOLD * stakingVault.getPastTotalSupply(snapshot)) / 1e18;

        assertGt(vetoThresholdTok, 0, "sanity: veto bar is positive in token units");
        assertLt(
            againstVotes,
            vetoThresholdTok,
            "PoC: holder cannot reach veto threshold despite owning 100% of recorded supply"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Test 2 — MITIGATION VERIFICATION
    //
    // Identical setup, but plainHolder calls delegateOptimistic(self) after deposit.
    //   • Optimistic votes at snapshot = 800,000 → veto numerator matches stake
    //   • castVote(Against) records full weight   → veto can be reached
    // ─────────────────────────────────────────────────────────────────────────

    function test_PoC_afterDelegateOptimistic_self_vetoWeightMatchesStake() public {
        // ── Step 1: Deposit AND call delegateOptimistic(self) ─────────────────
        underlying.mint(plainHolder, STAKE);

        vm.startPrank(plainHolder);
        underlying.approve(address(stakingVault), STAKE);
        stakingVault.deposit(STAKE, plainHolder);
        stakingVault.delegateOptimistic(plainHolder); // ← This is the fix
        vm.stopPrank();

        // ── Step 2: Submit optimistic proposal ───────────────────────────────
        underlying.mint(address(timelock), 1_000e18);

        (address[] memory targets, uint256[] memory values, bytes[] memory calldatas) =
            _singleCall(
                address(underlying),
                0,
                abi.encodeCall(IERC20.transfer, (alice, 1_000e18))
            );

        vm.prank(optimisticProposer);
        uint256 proposalId = governor.proposeOptimistic(
            targets, values, calldatas, "PoC after optimistic delegate"
        );

        // ── Step 3: Advance past snapshot ────────────────────────────────────
        uint256 snapshot = governor.proposalSnapshot(proposalId);
        vm.warp(snapshot + 1);

        // ✅ Optimistic votes now match stake
        assertEq(stakingVault.getPastOptimisticVotes(plainHolder, snapshot), STAKE);

        // ── Step 4: Cast Against vote — full weight recorded ──────────────────
        vm.prank(plainHolder);
        governor.castVote(proposalId, 0); // 0 = Against

        (uint256 againstVotes,,) = governor.proposalVotes(proposalId);

        // ✅ Against tally equals deposited stake — veto power is intact
        assertEq(againstVotes, STAKE);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────

    function _singleCall(address target, uint256 value, bytes memory callData)
        internal
        pure
        returns (
            address[] memory targets,
            uint256[] memory values,
            bytes[]   memory calldatas
        )
    {
        targets   = new address[](1);
        values    = new uint256[](1);
        calldatas = new bytes[](1);

        targets[0]   = target;
        values[0]    = value;
        calldatas[0] = callData;
    }
}
```

**Test 1 expected outcome:** `againstVotes == 0` despite the holder owning 100% of supply at snapshot. The proposal cannot be vetoed.

**Test 2 expected outcome:** `againstVotes == STAKE`. A single call to `delegateOptimistic(self)` after depositing is sufficient to restore full veto power.

---

### Recommended Mitigation

Three complementary remediation paths are available:

**1. Implicit Optimistic Self-Delegation on Mint (Contract Fix)**

Modify `StakingVault._update()` to treat a mint-to-receiver with an unset optimistic delegatee as an implicit self-delegation for optimistic checkpoint purposes. This ensures that `deposit()` alone produces consistent denominator and numerator growth:

```solidity
function _update(address from, address to, uint256 value)
    internal
    override(ERC20Upgradeable, ERC20VotesUpgradeable)
    accrueRewards(from, to)
{
    super._update(from, to, value);

    address optFrom = optimisticDelegatees[from];
    address optTo   = optimisticDelegatees[to];

    // ✅ FIX: On mint (from == address(0)), if the receiver has no optimistic delegatee,
    //         credit the receiver directly rather than silently no-oping on address(0)→address(0).
    if (from == address(0) && optTo == address(0)) {
        optTo = to;
    }

    _moveOptimisticDelegateVotes(optFrom, optTo, value);
}
```

> ⚠️ **Important:** This sketch addresses the mint path only. A full audit of transfer, burn, and explicit `delegateOptimistic()` change interactions is required before shipping to ensure consistent checkpoint semantics across all paths.

**2. Documentation and Integration Correction**

Replace all instances of "any token holder" in the README and integration guides with language that accurately reflects the requirement:

> *"Veto participation requires non-zero optimistic voting power at the proposal snapshot. Stake deposited via `deposit()` alone does not grant optimistic voting power; holders must additionally call `delegateOptimistic()` or use `depositAndDelegate()`."*

Require or bundle `delegateOptimistic()` (or `depositAndDelegate()`) in all documented and officially supported deposit flows.

**3. Threshold Denominator Alignment (Optional)**

If the intended invariant is that veto thresholds reflect only stake that is eligible to vote, redesign `state()` to use an optimistic-eligible supply as the denominator rather than `getPastTotalSupply`. This would require tracking a separate optimistic supply checkpoint, but would make the veto percentage semantically accurate at all times.

---

*Finding by **LØrdRevert** | Reserve Governor Contest · Cantina · April–May 2026*