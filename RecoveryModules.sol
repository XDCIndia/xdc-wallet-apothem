// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Signer, Sigs, HybridAuth, BadSignerSet} from "./HybridAuth.sol";

/// What a recovery module needs from HybridAccountV4.
interface IRecoverable {
    function proposeRecoveryFromModule(address newOwner, Signer[] calldata next, Sigs calldata proof, bool ifInactive)
        external;
    function lastActive() external view returns (uint256);
}

/// A guardian is a full hybrid key set of its own: ECDSA AND every post-quantum signer.
struct Guardian {
    address owner;
    Signer[] signers;
}

/// @title GuardianRecovery
/// @notice k-of-n guardians may PROPOSE a recovery of a HybridAccountV4 that enabled this
///         module. The account still waits at least 7 days and its current signer set can
///         cancel it (the owner veto). UNAUDITED, TESTNET ONLY.
///
/// Only the account itself configures its guardians (msg.sender == account, so through
/// execute(), which needs every key of the account), and every guardian proves its keys.
/// A key may appear once across all guardians: two "guardians" sharing a key are one.
contract GuardianRecovery {
    bytes32 private constant DOMAIN = sha256("XDC-GuardianRecovery-v1");
    uint256 public constant MAX_GUARDIANS = 8;

    mapping(address => bytes32) public guardiansHash; // sha256(abi.encode(threshold, guardians)), 0 = none
    mapping(address => uint64) public nonce; // +1 per change and per recovery: approvals work once

    event GuardiansSet(address indexed account, bytes32 config, uint256 threshold, uint256 guardians);
    event RecoveryRequested(address indexed account, bytes32 newConfig);

    error BadThreshold();
    error DuplicateGuardianKey();
    error NotGuardians();
    error NotEnoughApprovals();
    error Expired();

    function setHash(uint256 threshold, Guardian[] calldata gs) public pure returns (bytes32) {
        return sha256(abi.encode(threshold, gs));
    }

    /// What each guardian signs when it is added: binds the account and the whole set.
    function setupDigest(address account, bytes32 config) public view returns (bytes32) {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), account, nonce[account], config));
    }

    /// What `threshold` guardians sign to propose `newOwner, next` for `account`.
    function recoveryDigest(address account, bytes32 newConfig, uint256 deadline) public view returns (bytes32) {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), account, nonce[account], deadline, newConfig));
    }

    /// Called BY the account. An empty list removes the guardians.
    function setGuardians(uint256 threshold, Guardian[] calldata gs, Sigs[] calldata proofs) external {
        address account = msg.sender;
        bytes32 h;
        if (gs.length != 0) {
            if (threshold == 0 || threshold > gs.length || gs.length > MAX_GUARDIANS) revert BadThreshold();
            if (proofs.length != gs.length) revert NotEnoughApprovals();
            for (uint256 i; i < gs.length; ++i) {
                HybridAuth.checkSet(gs[i].owner, gs[i].signers);
                for (uint256 j; j < i; ++j) _distinct(gs[i], gs[j]);
            }
            h = setHash(threshold, gs);
            bytes32 d = setupDigest(account, h);
            for (uint256 i; i < gs.length; ++i) HybridAuth.verifyAll(gs[i].owner, gs[i].signers, d, proofs[i]);
        } else if (threshold != 0) {
            revert BadThreshold();
        }
        guardiansHash[account] = h;
        ++nonce[account];
        emit GuardiansSet(account, h, threshold, gs.length);
    }

    /// `who` lists the approving guardians by index, strictly ascending, so none counts twice.
    function recover(address account, uint256 threshold, Guardian[] calldata gs, uint256[] calldata who,
                     Sigs[] calldata approvals, address newOwner, Signer[] calldata next, uint256 deadline,
                     Sigs calldata proof) external {
        bytes32 h = guardiansHash[account];
        if (h == bytes32(0) || setHash(threshold, gs) != h) revert NotGuardians();
        if (who.length < threshold || approvals.length != who.length) revert NotEnoughApprovals();
        if (block.timestamp > deadline) revert Expired();
        bytes32 newConfig = HybridAuth.configHash(newOwner, next);
        bytes32 d = recoveryDigest(account, newConfig, deadline);
        for (uint256 i; i < who.length; ++i) {
            if (i != 0 && who[i] <= who[i - 1]) revert NotEnoughApprovals();
            Guardian calldata g = gs[who[i]];
            HybridAuth.verifyAll(g.owner, g.signers, d, approvals[i]);
        }
        ++nonce[account];
        emit RecoveryRequested(account, newConfig);
        IRecoverable(account).proposeRecoveryFromModule(newOwner, next, proof, false);
    }

    function _distinct(Guardian calldata a, Guardian calldata b) private pure {
        if (a.owner == b.owner) revert DuplicateGuardianKey();
        for (uint256 i; i < a.signers.length; ++i) {
            for (uint256 j; j < b.signers.length; ++j) {
                if (a.signers[i].keyHash == b.signers[j].keyHash) revert DuplicateGuardianKey();
            }
        }
    }
}

/// @title InheritanceRecovery
/// @notice A dead-man switch: once a HybridAccountV4 has had no authorised action for
///         `inactivity` seconds, its pre-set heir set (ECDSA AND post-quantum) may PROPOSE a
///         recovery. The account still waits at least 7 days and its current set can cancel
///         it; any authorised action also voids the claim and restarts the clock. UNAUDITED.
contract InheritanceRecovery {
    bytes32 private constant DOMAIN = sha256("XDC-InheritanceRecovery-v1");
    uint256 public constant MIN_INACTIVITY = 30 days;

    mapping(address => bytes32) public heirHash; // configHash of the heir set, 0 = none
    mapping(address => uint256) public inactivity;
    mapping(address => uint64) public nonce;

    event HeirSet(address indexed account, bytes32 heir, uint256 inactivity);
    event InheritanceClaimed(address indexed account, bytes32 newConfig);

    error InactivityTooShort();
    error NotHeir();
    error StillActive();
    error Expired();

    function setupDigest(address account, bytes32 heir, uint256 inactivity_) public view returns (bytes32) {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), account, nonce[account], heir, inactivity_));
    }

    function claimDigest(address account, bytes32 newConfig, uint256 deadline) public view returns (bytes32) {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), account, nonce[account], deadline, newConfig));
    }

    /// Called BY the account; the heir set proves its keys. Zero owner and no signers removes it.
    function setHeir(address heirOwner, Signer[] calldata heirSet, uint256 inactivity_, Sigs calldata proof) external {
        address account = msg.sender;
        bytes32 h;
        if (heirOwner != address(0) || heirSet.length != 0) {
            if (inactivity_ < MIN_INACTIVITY) revert InactivityTooShort();
            HybridAuth.checkSet(heirOwner, heirSet);
            h = HybridAuth.configHash(heirOwner, heirSet);
            HybridAuth.verifyAll(heirOwner, heirSet, setupDigest(account, h, inactivity_), proof);
        } else if (inactivity_ != 0) {
            revert BadSignerSet();
        }
        heirHash[account] = h;
        inactivity[account] = inactivity_;
        ++nonce[account];
        emit HeirSet(account, h, inactivity_);
    }

    function claim(address account, address heirOwner, Signer[] calldata heirSet, address newOwner,
                   Signer[] calldata next, uint256 deadline, Sigs calldata approval, Sigs calldata proof) external {
        bytes32 h = heirHash[account];
        if (h == bytes32(0) || HybridAuth.configHash(heirOwner, heirSet) != h) revert NotHeir();
        if (block.timestamp < IRecoverable(account).lastActive() + inactivity[account]) revert StillActive();
        if (block.timestamp > deadline) revert Expired();
        bytes32 newConfig = HybridAuth.configHash(newOwner, next);
        HybridAuth.verifyAll(heirOwner, heirSet, claimDigest(account, newConfig, deadline), approval);
        ++nonce[account];
        emit InheritanceClaimed(account, newConfig);
        IRecoverable(account).proposeRecoveryFromModule(newOwner, next, proof, true);
    }
}
