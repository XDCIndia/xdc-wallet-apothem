// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Signer, Sigs, HybridAuth} from "./HybridAuth.sol";

/// The one Safe function a module uses (Safe v1.3+ ModuleManager). operation 0 = CALL.
interface ISafe {
    function execTransactionFromModule(address to, uint256 value, bytes calldata data, uint8 operation)
        external returns (bool success);
}

/// @title PQSafeModule
/// @notice A Safe module that moves the Safe's funds only when an ECDSA key AND every
///         configured post-quantum signer sign, with the same IPQVerifier contracts and the
///         same AND rule as HybridAccountV3/V4. UNAUDITED, TESTNET ONLY.
///
/// The Safe's own owners (ECDSA) can still use the Safe directly and can remove the module.
/// For quantum safety the Safe must ALSO be locked down: a guard that refuses every
/// transaction not coming from this module, or owners whose keys never sign again.
///
///  - setup(): called BY the Safe (its owners' threshold) once, with proof of possession.
///    The Safe cannot overwrite it afterwards: every later change needs every current
///    signature of the module's set, a proof from the new set and `rotationDelay`.
///  - exec(): CALL only. DELEGATECALL could rewrite the Safe's storage, owners and modules.
contract PQSafeModule {
    bytes32 private constant DOMAIN = sha256("XDC-PQSafeModule-v1");
    uint8 public constant KIND_EXEC = 1;
    uint8 public constant KIND_ROTATE = 2;
    uint8 public constant KIND_CANCEL_ROTATION = 3;

    uint256 public immutable rotationDelay;

    struct Config {
        address owner;
        uint64 epoch;
        uint64 nonce;
        bytes32 configId;
        bytes32 pending;
        uint256 readyAt;
    }

    mapping(address => Config) public configs;
    mapping(address => Signer[]) private _signers;

    event SafeSetup(address indexed safe, address owner, uint256 signers);
    event Executed(address indexed safe, uint64 indexed nonce, address to, uint256 value);
    event RotationProposed(address indexed safe, bytes32 config, uint256 readyAt);
    event RotationCancelled(address indexed safe);
    event Rotated(address indexed safe, uint64 epoch);

    error AlreadySetUp();
    error NotSetUp();
    error Expired();
    error ExecFailed();
    error NoSuchRotation();
    error RotationNotReady();

    constructor(uint256 rotationDelay_) {
        rotationDelay = rotationDelay_;
    }

    function signers(address safe) external view returns (Signer[] memory) {
        return _signers[safe];
    }

    function setupDigest(address safe, bytes32 config) public view returns (bytes32) {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), safe, "setup", config));
    }

    function rotationProofDigest(address safe, bytes32 config) public view returns (bytes32) {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), safe, configs[safe].configId, "rotate", config));
    }

    function digest(address safe, uint8 kind, uint256 deadline, bytes32 payload) public view returns (bytes32) {
        Config storage c = configs[safe];
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), safe, c.configId, kind, c.nonce, deadline, payload));
    }

    function callHash(address to, uint256 value, bytes calldata data) public pure returns (bytes32) {
        return sha256(abi.encode(to, value, sha256(data)));
    }

    function setup(address owner_, Signer[] calldata set, Sigs calldata proof) external {
        address safe = msg.sender;
        if (configs[safe].configId != bytes32(0)) revert AlreadySetUp();
        HybridAuth.checkSet(owner_, set);
        HybridAuth.verifyAll(owner_, set, setupDigest(safe, HybridAuth.configHash(owner_, set)), proof);
        _set(safe, 0, owner_, set);
        emit SafeSetup(safe, owner_, set.length);
    }

    /// Anyone may submit; the signatures decide.
    function exec(address safe, address to, uint256 value, bytes calldata data, uint256 deadline, Sigs calldata sigs)
        external
    {
        uint64 n = _authorise(safe, KIND_EXEC, deadline, callHash(to, value, data), sigs);
        if (!ISafe(safe).execTransactionFromModule(to, value, data, 0)) revert ExecFailed();
        emit Executed(safe, n, to, value);
    }

    function proposeRotation(address safe, address newOwner, Signer[] calldata next, uint256 deadline,
                             Sigs calldata sigs, Sigs calldata proof) external {
        bytes32 h = HybridAuth.configHash(newOwner, next);
        _authorise(safe, KIND_ROTATE, deadline, h, sigs);
        HybridAuth.checkSet(newOwner, next);
        HybridAuth.verifyAll(newOwner, next, rotationProofDigest(safe, h), proof);
        Config storage c = configs[safe];
        c.pending = h;
        c.readyAt = block.timestamp + rotationDelay;
        emit RotationProposed(safe, h, c.readyAt);
    }

    function cancelRotation(address safe, uint256 deadline, Sigs calldata sigs) external {
        Config storage c = configs[safe];
        if (c.pending == bytes32(0)) revert NoSuchRotation();
        _authorise(safe, KIND_CANCEL_ROTATION, deadline, c.pending, sigs);
        delete c.pending;
        delete c.readyAt;
        emit RotationCancelled(safe);
    }

    function applyRotation(address safe, address newOwner, Signer[] calldata next) external {
        Config storage c = configs[safe];
        if (c.pending == bytes32(0) || HybridAuth.configHash(newOwner, next) != c.pending) revert NoSuchRotation();
        if (block.timestamp < c.readyAt) revert RotationNotReady();
        _set(safe, c.epoch + 1, newOwner, next);
        emit Rotated(safe, c.epoch);
    }

    function _authorise(address safe, uint8 kind, uint256 deadline, bytes32 payload, Sigs calldata sigs)
        private returns (uint64 n)
    {
        Config storage c = configs[safe];
        if (c.configId == bytes32(0)) revert NotSetUp();
        if (block.timestamp > deadline) revert Expired();
        n = c.nonce;
        HybridAuth.verifyAll(c.owner, _signers[safe], digest(safe, kind, deadline, payload), sigs);
        c.nonce = n + 1;
    }

    function _set(address safe, uint64 epoch_, address owner_, Signer[] calldata set) private {
        Config storage c = configs[safe];
        c.owner = owner_;
        c.epoch = epoch_;
        delete c.pending;
        delete c.readyAt;
        delete _signers[safe];
        for (uint256 i; i < set.length; ++i) _signers[safe].push(set[i]);
        c.configId = sha256(abi.encode(safe, epoch_, owner_, set));
    }
}
