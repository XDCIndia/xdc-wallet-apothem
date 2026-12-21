// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPQVerifier} from "./PQVerifiers.sol";

/// ERC-4337 v0.7 operation, as the EntryPoint passes it to an account.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// Implemented by HybridDeployer: hands the setup proof to a wallet it is creating, so the
/// proof need not be part of the creation code (see the constructor).
interface IProofSource {
    function setupProof() external view returns (bytes memory);
}

/// @title HybridAccountV3
/// @notice A smart account that moves funds only when ECDSA AND every configured
///         post-quantum signature agree. Unlike v1/v2 the post-quantum part is a
///         list of 1 to 4 signers, each with its own scheme, and it can be changed.
///
/// UNAUDITED, TESTNET ONLY.
///
/// Rules:
///  - ALL signers must sign. There is no threshold and no "any one of" mode: an OR
///    over schemes is only as strong as its weakest member.
///  - Every signed digest commits to the whole signer set (`configId`), so a
///    signature made for one set is worthless under any other.
///  - A signer set is accepted only with proof that it works: the constructor and
///    proposeRotation both run a real signature through every verifier, by the same
///    code path payments use. A wrong precompile address, input order or key
///    therefore fails at setup instead of locking funds later.
///  - Changing the set needs all current signatures, plus that proof from the new
///    set, plus a delay. The current set can cancel it during the delay.
///  - An ERC-4337 EntryPoint is optional (zero = off) and fixed for life. It is
///    TRUSTED: it can make this account pay without showing a signature. That is
///    why setupDigest covers it: a deployer cannot slip in another one.
///  - Recovery is optional and OFF by default. Without it, one lost key or one broken
///    verifier locks the funds. With it, a second, separate set of keys can replace the
///    signers after a wait of at least MIN_RECOVERY_DELAY, and the current set can stop
///    that. It needs ECDSA and post-quantum signatures too, so it is no weak back door.
///    Give it other verifier contracts: the same broken verifier would break both sets.
///
/// Constructor proofs count towards the 49,152-byte initcode limit, so very large
/// signatures (SLH-DSA-192f and up) have to be added by rotation after deployment.
contract HybridAccountV3 {
    bytes32 private constant DOMAIN = sha256("XDC-HybridAccount-v3");
    bytes32 private constant SETUP_DOMAIN = sha256("XDC-HybridAccount-v3-setup");
    uint256 private constant HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    uint8 public constant KIND_EXECUTE = 1;
    uint8 public constant KIND_BATCH = 2;
    uint8 public constant KIND_CANCEL = 3;
    uint8 public constant KIND_ROTATE = 4;
    uint8 public constant KIND_CANCEL_ROTATION = 5;
    uint8 public constant KIND_MESSAGE = 6; // ERC-1271
    uint8 public constant KIND_USEROP = 7; // ERC-4337
    uint8 public constant KIND_SET_RECOVERY = 8;
    uint8 public constant KIND_CANCEL_RECOVERY = 9;
    uint8 public constant KIND_RECOVER = 10; // signed by the recovery set

    uint256 public constant MIN_RECOVERY_DELAY = 7 days;

    uint256 public constant MAX_SIGNERS = 4;
    uint256 public constant MAX_RETURNDATA = 1024;
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes32 private constant GUARD_SLOT = keccak256("XDC-HybridAccountV3.guard");

    struct Signer {
        IPQVerifier verifier;
        bytes32 keyHash; // keccak256 of the exact key bytes given to the verifier
    }

    struct PQSig {
        bytes key;
        bytes sig;
    }

    /// One ECDSA signature and one entry per signer, in signer order.
    struct Sigs {
        uint8 v;
        bytes32 r;
        bytes32 s;
        PQSig[] pq;
    }

    struct Auth {
        uint192 channel;
        uint256 deadline;
        Sigs sigs;
    }

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    /// Seconds between proposing a signer change and applying it.
    uint256 public immutable rotationDelay;

    /// ERC-4337 EntryPoint, or zero if the account does not use one.
    address public immutable entryPoint;

    address public owner;
    uint64 public epoch; // +1 per applied rotation
    bytes32 public configId;
    Signer[] private _signers;

    bytes32 public pendingConfig; // hash of the proposed owner and signers, 0 if none
    uint256 public pendingReadyAt;

    mapping(uint192 => uint64) public sequences;

    bytes32 public recoveryConfig; // configHash of the recovery set, 0 if recovery is off
    uint256 public recoveryDelay;
    uint64 public recoverySequence; // +1 per recovery proposal
    bytes32 public pendingRecovery; // configHash of the proposed new set, 0 if none
    uint256 public recoveryReadyAt;

    event Executed(uint192 indexed channel, uint64 indexed sequence, address indexed target, uint256 value);
    event BatchExecuted(uint192 indexed channel, uint64 indexed sequence, uint256 calls);
    event Cancelled(uint192 indexed channel, uint64 indexed sequence);
    event UserOpExecuted(uint256 calls);
    event ReturndataTruncated(address indexed target, uint256 offered, uint256 kept);
    event ConfigSet(uint64 indexed epoch, address owner, Signer[] signers);
    event RotationProposed(bytes32 indexed config, uint256 readyAt);
    event RotationCancelled(bytes32 indexed config);
    event RecoverySet(bytes32 indexed config, uint256 delay);
    event RecoveryProposed(bytes32 indexed config, uint256 readyAt);
    event RecoveryCancelled(bytes32 indexed config);

    error Expired();
    error BadSignerSet();
    error WrongSignatureCount();
    error NonCanonicalSignature();
    error WrongKey(uint256 signer);
    error ClassicalAuthFailed();
    error QuantumAuthFailed(uint256 signer);
    error Reentrancy();
    error CallFailed(uint256 index);
    error EmptyBatch();
    error NoSuchRotation();
    error RotationNotReady();
    error NotEntryPoint();
    error BadEntryPoint();
    error RecoveryDelayTooShort();
    error NotRecoverySet();
    error NoSuchRecovery();
    error RecoveryNotReady();

    /// `proof` signs setupDigest(owner_, signers_, delay, entryPoint_) with every key.
    /// A proof with v == 0 (never a valid ECDSA signature) means "ask the deploying contract":
    /// the proof then comes from IProofSource(msg.sender).setupProof(). That keeps the
    /// randomised signatures out of the creation code, so the CREATE2 address depends only
    /// on the keys and can be computed, and funded, before any signature exists. The proof
    /// is checked exactly the same way wherever it comes from.
    constructor(address owner_, Signer[] memory signers_, uint256 delay, address entryPoint_,
                Sigs memory proof) {
        if (entryPoint_ != address(0) && entryPoint_.code.length == 0) revert BadEntryPoint();
        _checkSet(owner_, signers_);
        if (proof.v == 0) proof = abi.decode(IProofSource(msg.sender).setupProof(), (Sigs));
        _verifyAll(owner_, signers_, setupDigest(owner_, signers_, delay, entryPoint_), proof);
        rotationDelay = delay;
        entryPoint = entryPoint_;
        _setConfig(0, owner_, signers_);
    }

    receive() external payable {}

    // ----------------------------------------------------------------- digests
    function setupDigest(address owner_, Signer[] memory signers_, uint256 delay, address entryPoint_)
        public view returns (bytes32)
    {
        return sha256(abi.encode(SETUP_DOMAIN, block.chainid, configHash(owner_, signers_), delay,
                                 entryPoint_));
    }

    /// What the NEW set signs to prove it works before it can be proposed.
    function rotationProofDigest(address owner_, Signer[] memory signers_)
        public view returns (bytes32)
    {
        return sha256(abi.encode(SETUP_DOMAIN, block.chainid, address(this), configId,
                                 configHash(owner_, signers_)));
    }

    function configHash(address owner_, Signer[] memory signers_) public pure returns (bytes32) {
        return sha256(abi.encode(owner_, signers_));
    }

    function digest(uint8 kind, uint192 channel, uint64 sequence, uint256 deadline,
                    bytes32 payloadHash)
        public view returns (bytes32)
    {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), configId, kind,
                                 channel, sequence, deadline, payloadHash));
    }

    function callHash(Call calldata c) public pure returns (bytes32) {
        return sha256(abi.encode(c.target, c.value, sha256(c.data)));
    }

    function batchHash(Call[] calldata cs) public pure returns (bytes32) {
        bytes32[] memory each = new bytes32[](cs.length);
        for (uint256 i; i < cs.length; ++i) each[i] = callHash(cs[i]);
        return sha256(abi.encode(each));
    }

    function signers() external view returns (Signer[] memory) {
        return _signers;
    }

    // ------------------------------------------------------------ verification
    function _checkSet(address owner_, Signer[] memory set) private view {
        if (owner_ == address(0) || set.length == 0 || set.length > MAX_SIGNERS) {
            revert BadSignerSet();
        }
        for (uint256 i; i < set.length; ++i) {
            if (address(set[i].verifier).code.length == 0) revert BadSignerSet();
            for (uint256 j; j < i; ++j) {
                if (set[i].keyHash == set[j].keyHash) revert BadSignerSet();
            }
        }
    }

    /// The only place signatures are checked. Reverts unless every one is valid.
    function _verifyAll(address owner_, Signer[] memory set, bytes32 h, Sigs memory g)
        private view
    {
        if (g.pq.length != set.length) revert WrongSignatureCount();
        if ((g.v != 27 && g.v != 28) || uint256(g.s) > HALF_ORDER) revert NonCanonicalSignature();
        if (ecrecover(h, g.v, g.r, g.s) != owner_) revert ClassicalAuthFailed();
        for (uint256 i; i < set.length; ++i) {
            if (keccak256(g.pq[i].key) != set[i].keyHash) revert WrongKey(i);
            if (!set[i].verifier.verify(g.pq[i].key, h, g.pq[i].sig)) revert QuantumAuthFailed(i);
        }
    }

    function _authorise(uint8 kind, Auth calldata a, bytes32 payloadHash)
        private returns (uint64 sequence)
    {
        if (block.timestamp > a.deadline) revert Expired();
        sequence = sequences[a.channel];
        _verifyAll(owner, _signers, digest(kind, a.channel, sequence, a.deadline, payloadHash), a.sigs);
        sequences[a.channel] = sequence + 1;
    }

    // ---------------------------------------------------------------- payments
    function execute(Call calldata c, Auth calldata a) external returns (bytes memory result) {
        _enter();
        uint64 sequence = _authorise(KIND_EXECUTE, a, callHash(c));
        result = _call(c, 0);
        emit Executed(a.channel, sequence, c.target, c.value);
        _leave();
    }

    function executeBatch(Call[] calldata cs, Auth calldata a) external {
        if (cs.length == 0) revert EmptyBatch();
        _enter();
        uint64 sequence = _authorise(KIND_BATCH, a, batchHash(cs));
        for (uint256 i; i < cs.length; ++i) _call(cs[i], i);
        emit BatchExecuted(a.channel, sequence, cs.length);
        _leave();
    }

    function cancel(Auth calldata a) external {
        _enter();
        emit Cancelled(a.channel, _authorise(KIND_CANCEL, a, bytes32(0)));
        _leave();
    }

    // ---------------------------------------------------------- signer changes
    /// `a` is signed by the current set over configHash(newOwner, next);
    /// `proof` is signed by the new set over rotationProofDigest(newOwner, next).
    /// Replaces any earlier proposal and restarts the delay.
    function proposeRotation(address newOwner, Signer[] calldata next, Auth calldata a,
                             Sigs calldata proof) external {
        _enter();
        bytes32 h = configHash(newOwner, next);
        _authorise(KIND_ROTATE, a, h);
        _checkSet(newOwner, next);
        _verifyAll(newOwner, next, rotationProofDigest(newOwner, next), proof);
        pendingConfig = h;
        pendingReadyAt = block.timestamp + rotationDelay;
        emit RotationProposed(h, pendingReadyAt);
        _leave();
    }

    function cancelRotation(Auth calldata a) external {
        _enter();
        bytes32 h = pendingConfig;
        if (h == bytes32(0)) revert NoSuchRotation();
        _authorise(KIND_CANCEL_ROTATION, a, h);
        delete pendingConfig;
        delete pendingReadyAt;
        emit RotationCancelled(h);
        _leave();
    }

    /// Anyone may apply an authorised rotation once the delay is over. Signatures
    /// made under the old set, used or not, stop being valid here.
    function applyRotation(address newOwner, Signer[] calldata next) external {
        _enter();
        if (pendingConfig == bytes32(0) || configHash(newOwner, next) != pendingConfig) {
            revert NoSuchRotation();
        }
        if (block.timestamp < pendingReadyAt) revert RotationNotReady();
        _setConfig(epoch + 1, newOwner, next);
        _leave();
    }

    // --------------------------------------------------------------- recovery
    /// What the recovery set signs to prove that it works before it is accepted.
    function recoveryProofDigest(bytes32 config, uint256 delay) public view returns (bytes32) {
        return sha256(abi.encode(SETUP_DOMAIN, block.chainid, address(this), configId, config, delay,
                                 KIND_SET_RECOVERY));
    }

    /// Turns recovery on, changes it, or (zero owner, no signers, zero delay) turns it
    /// off. `a` is signed by the current set over sha256(abi.encode(config, delay)),
    /// `proof` by the recovery set. Drops a recovery that is waiting.
    function setRecovery(address recOwner, Signer[] calldata recSet, uint256 delay, Auth calldata a,
                         Sigs calldata proof) external {
        _enter();
        bytes32 config;
        if (recOwner != address(0) || recSet.length != 0) {
            config = configHash(recOwner, recSet);
            if (delay < MIN_RECOVERY_DELAY) revert RecoveryDelayTooShort();
            _checkSet(recOwner, recSet);
            _verifyAll(recOwner, recSet, recoveryProofDigest(config, delay), proof);
        } else if (delay != 0) {
            revert BadSignerSet();
        }
        _authorise(KIND_SET_RECOVERY, a, sha256(abi.encode(config, delay)));
        recoveryConfig = config;
        recoveryDelay = delay;
        _dropRecovery();
        emit RecoverySet(config, delay);
        _leave();
    }

    /// Starts the wait. `approval` is signed by the recovery set over
    /// digest(KIND_RECOVER, 0, recoverySequence, deadline, configHash(newOwner, next)),
    /// `proof` by the new set over rotationProofDigest(newOwner, next).
    function proposeRecovery(address recOwner, Signer[] calldata recSet, address newOwner,
                             Signer[] calldata next, uint256 deadline, Sigs calldata approval,
                             Sigs calldata proof) external {
        _enter();
        if (recoveryConfig == bytes32(0) || configHash(recOwner, recSet) != recoveryConfig) {
            revert NotRecoverySet();
        }
        if (block.timestamp > deadline) revert Expired();
        bytes32 h = configHash(newOwner, next);
        _verifyAll(recOwner, recSet, digest(KIND_RECOVER, 0, recoverySequence, deadline, h), approval);
        _checkSet(newOwner, next);
        _verifyAll(newOwner, next, rotationProofDigest(newOwner, next), proof);
        ++recoverySequence;
        pendingRecovery = h;
        recoveryReadyAt = block.timestamp + recoveryDelay;
        emit RecoveryProposed(h, recoveryReadyAt);
        _leave();
    }

    /// The current set stops a recovery it did not want. Replace the recovery set too,
    /// with setRecovery: whoever proposed this holds its keys.
    function cancelRecovery(Auth calldata a) external {
        _enter();
        bytes32 h = pendingRecovery;
        if (h == bytes32(0)) revert NoSuchRecovery();
        _authorise(KIND_CANCEL_RECOVERY, a, h);
        _dropRecovery();
        emit RecoveryCancelled(h);
        _leave();
    }

    /// Anyone may finish a recovery once the wait is over.
    function applyRecovery(address newOwner, Signer[] calldata next) external {
        _enter();
        if (pendingRecovery == bytes32(0) || configHash(newOwner, next) != pendingRecovery) {
            revert NoSuchRecovery();
        }
        if (block.timestamp < recoveryReadyAt) revert RecoveryNotReady();
        _setConfig(epoch + 1, newOwner, next);
        _leave();
    }

    function _dropRecovery() private {
        delete pendingRecovery;
        delete recoveryReadyAt;
    }

    /// Also drops every waiting change: it was approved for the set that now ends.
    function _setConfig(uint64 epoch_, address owner_, Signer[] memory set) private {
        delete pendingConfig;
        delete pendingReadyAt;
        _dropRecovery();
        epoch = epoch_;
        owner = owner_;
        delete _signers;
        for (uint256 i; i < set.length; ++i) _signers.push(set[i]);
        configId = sha256(abi.encode(epoch_, owner_, set));
        emit ConfigSet(epoch_, owner_, set);
    }

    // --------------------------------------------------------------- ERC-1271
    /// The keys sign messageDigest(hash), never `hash` itself. Signing a bare hash
    /// would let a dapp ask for a "message" that is really a payment digest, and
    /// would let the signature be replayed on another account with the same keys.
    function messageDigest(bytes32 hash) public view returns (bytes32) {
        return digest(KIND_MESSAGE, 0, 0, 0, hash);
    }

    /// signature = abi.encode(Sigs). Returns 0 for anything invalid or malformed.
    function isValidSignature(bytes32 hash, bytes calldata signature)
        external view returns (bytes4)
    {
        try this.checkSigs(messageDigest(hash), signature) {
            return ERC1271_MAGIC;
        } catch {
            return bytes4(0);
        }
    }

    /// Reverts unless `signature` is valid for `h` under the current set.
    function checkSigs(bytes32 h, bytes calldata signature) external view {
        _verifyAll(owner, _signers, h, abi.decode(signature, (Sigs)));
    }

    // --------------------------------------------------------------- ERC-4337
    /// What the keys sign for a user operation. The EntryPoint's hash already covers
    /// the calls, nonce, gas, chain and EntryPoint; this adds the kind and signer set.
    function userOpDigest(bytes32 userOpHash) public view returns (bytes32) {
        return digest(KIND_USEROP, 0, 0, 0, userOpHash);
    }

    /// signature = abi.encode(Sigs). Returns 1 for any signature that is not valid,
    /// so a bundler can simulate with a placeholder. Nonces are the EntryPoint's.
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash,
                            uint256 missingAccountFunds) external returns (uint256 failed) {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        try this.checkSigs(userOpDigest(userOpHash), op.signature) {} catch { failed = 1; }
        if (missingAccountFunds != 0) {
            // The EntryPoint checks that it was paid, so the result is not needed here.
            (bool paid,) = msg.sender.call{value: missingAccountFunds}("");
            paid;
        }
    }

    /// The call a user operation makes: all calls succeed or none does.
    function executeUserOp(Call[] calldata cs) external {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        if (cs.length == 0) revert EmptyBatch();
        _enter();
        for (uint256 i; i < cs.length; ++i) _call(cs[i], i);
        emit UserOpExecuted(cs.length);
        _leave();
    }

    // -------------------------------------------------------- receiving tokens
    /// ERC-721 and ERC-1155 "safe" transfers fail unless the receiver answers these.
    function onERC721Received(address, address, uint256, bytes calldata)
        external pure returns (bytes4)
    {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        external pure returns (bytes4)
    {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata,
                                    bytes calldata) external pure returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

    /// ERC-165, ERC-721 receiver, ERC-1155 receiver, ERC-1271.
    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 || id == 0x150b7a02 || id == 0x4e2312e0 || id == ERC1271_MAGIC;
    }

    // --------------------------------------------------------------- internals
    function _call(Call calldata c, uint256 index) private returns (bytes memory out) {
        address target = c.target;
        uint256 value = c.value;
        bytes calldata data = c.data;
        bool ok;
        uint256 offered;
        uint256 kept;

        assembly ("memory-safe") {
            let input := mload(0x40)
            calldatacopy(input, data.offset, data.length)
            ok := call(gas(), target, value, input, data.length, 0, 0)
            offered := returndatasize()
            kept := offered
            if gt(kept, MAX_RETURNDATA) { kept := MAX_RETURNDATA }
            out := mload(0x40)
            mstore(out, kept)
            returndatacopy(add(out, 0x20), 0, kept)
            mstore(0x40, add(add(out, 0x20), and(add(kept, 0x1f), not(0x1f))))
        }

        if (!ok) revert CallFailed(index);
        if (offered > kept) emit ReturndataTruncated(target, offered, kept);
    }

    function _enter() private {
        bytes32 slot = GUARD_SLOT;
        uint256 busy;
        assembly { busy := tload(slot) }
        if (busy != 0) revert Reentrancy();
        assembly { tstore(slot, 1) }
    }

    function _leave() private {
        bytes32 slot = GUARD_SLOT;
        assembly { tstore(slot, 0) }
    }
}
