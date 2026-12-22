// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation, IProofSource} from "./HybridAccountV3.sol";
import {IPQVerifier} from "./PQVerifiers.sol";
import {Signer, Sigs, HybridAuth, BadSignerSet} from "./HybridAuth.sol";

/// @title HybridAccountV4
/// @notice HybridAccountV3 (ECDSA AND every post-quantum signer for everything that moves
///         funds, rotation with delay and proof of possession, recovery, ERC-4337, ERC-1271)
///         plus four optional protections. All are off until the full signer set turns them on.
///
/// UNAUDITED, TESTNET ONLY.
///
///  1. Spending caps. A default cap that EVERY payment is charged to, whatever its channel, and
///     optional extra caps per channel. A channel cap never adds to the default one. The
///     allowance starts full and refills continuously at `cap` per 24 hours, so a full
///     allowance plus one day of refill, up to TWICE the cap, can leave within 24 hours.
///     ERC-4337 gas prepayments count too.
///     Only value the wallet actually sends counts, never an amount someone declares. A call
///     that carries data (a token transfer, an approval, any contract call) cannot be valued,
///     so on a capped channel it is not allowed immediately: it goes through schedule().
///     Tightening a cap is immediate; loosening or removing one waits the rotation delay.
///     While a default cap is set, ERC-1271 answers no: a signed permit would bypass the cap.
///  2. Delayed payments ("send with undo"). schedule() records signed calls with a release
///     time; until then the signer set can cancel them, afterwards anyone can release them.
///     Over the cap, a payment must be scheduled at least `rotationDelay` ahead. A scheduled
///     payment dies with the signer set that signed it (any rotation, recovery or escape).
///  3. Freeze key. An optional extra key (meant to be SLH-DSA, kept apart from the others)
///     whose ONE signature freezes the wallet: no payment, no scheduled release, no ERC-4337
///     operation, no ERC-1271 approval. The freeze key cannot unfreeze, rotate or take
///     anything. A frozen wallet leaves that state only by
///       - escape(): an immediate change to the set that was PRE-COMMITTED (by hash) when the
///         freeze key was set, which must prove possession; or
///       - a normal rotation or recovery: every current signature AND the full delay.
///     Freezing does not touch payment sequences; payments signed before a freeze stay valid
///     for the same signer set, but cannot run while frozen.
///  4. Recovery modules (GuardianRecovery k-of-n, InheritanceRecovery). An enabled module may
///     PROPOSE a recovery; it still waits at least MIN_RECOVERY_DELAY and the current set can
///     cancel it, exactly like the recovery set's own proposal. `lastActive` records the last
///     action the full set authorised, for inheritance: it voids a pending inheritance claim.
///  5. Every proposal (rotation, recovery, looser cap, freeze set-up) expires PROPOSAL_LIFETIME
///     after it is ready.
///
/// Every change of the signer set (rotation, recovery, escape) replaces the ECDSA owner
/// with the rest of the set and voids everything the old set signed or set up for later
/// takeovers: the recovery set, the recovery modules and the escape set are OFF until the new
/// set turns them on again. Caps and the freeze key stay (a freeze key alone can take nothing,
/// and the current set can replace it, also while frozen).
contract HybridAccountV4 {
    bytes32 private constant DOMAIN = sha256("XDC-HybridAccount-v4");
    bytes32 private constant SETUP_DOMAIN = sha256("XDC-HybridAccount-v4-setup");
    bytes32 private constant FREEZE_DOMAIN = sha256("XDC-HybridAccount-v4-freeze");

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
    uint8 public constant KIND_SET_CAP = 11;
    uint8 public constant KIND_SCHEDULE = 12;
    uint8 public constant KIND_CANCEL_SCHEDULED = 13;
    uint8 public constant KIND_SET_FREEZE = 14;
    uint8 public constant KIND_SET_MODULE = 15;

    uint256 public constant MIN_RECOVERY_DELAY = 7 days;
    uint256 public constant MIN_ROTATION_DELAY = 1 hours;
    uint256 public constant MAX_ROTATION_DELAY = 30 days;
    uint256 public constant PROPOSAL_LIFETIME = 14 days; // from the moment a proposal is ready
    uint256 public constant MAX_RETURNDATA = 1024;
    uint192 public constant DEFAULT_CHANNEL = type(uint192).max; // its cap holds for all channels together
    uint192 public constant USEROP_CHANNEL = type(uint192).max - 1; // ERC-4337 operations and their gas
    uint256 public constant UNLIMITED = type(uint256).max;
    uint256 public constant MAX_CAP = type(uint128).max;
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes32 private constant GUARD_SLOT = keccak256("XDC-HybridAccountV4.guard");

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

    struct Bucket {
        uint128 left; // spendable at time `at`
        uint64 at; // 0 = never used: full allowance
    }

    struct Pending {
        bytes32 what; // hash of the change, 0 if none
        uint64 readyAt;
        uint64 epoch; // the set that approved it: a later set voids it
    }

    struct Scheduled {
        bytes32 callsHash;
        uint64 releaseAt;
        uint64 epoch;
    }

    uint256 public immutable rotationDelay;
    address public immutable entryPoint;

    address public owner;
    uint64 public epoch;
    bytes32 public configId;
    Signer[] private _signers;
    uint256 public lastActive;

    bytes32 public pendingConfig;
    uint256 public pendingReadyAt;
    mapping(uint192 => uint64) public sequences;

    bytes32 public recoveryConfig;
    uint256 public recoveryDelay;
    uint64 public recoverySequence;
    bytes32 public pendingRecovery;
    uint256 public recoveryReadyAt;
    uint256 private _claimedAt; // when an inheritance claim was proposed, 0 for any other recovery
    mapping(uint64 => mapping(address => bool)) private _modules; // per epoch: a new set starts with none

    mapping(uint192 => uint256) public capOf; // per 24 h; 0 or UNLIMITED = none of its own
    mapping(uint192 => Bucket) public buckets;
    mapping(uint192 => Pending) public pendingCap; // what = sha256(abi.encode(cap))

    mapping(uint256 => Scheduled) public scheduled;
    uint256 public scheduledCount;

    IPQVerifier public freezeVerifier;
    bytes32 public freezeKeyHash; // 0 = no freeze key
    bytes32 public escapeConfig; // configHash of the pre-committed escape set
    uint64 public freezeNonce; // +1 per freeze, so a freeze signature works once
    bool public frozen;
    Pending public pendingFreeze; // what = sha256(abi.encode(verifier, keyHash, escape))

    event Executed(uint192 indexed channel, uint64 indexed sequence, address indexed target, uint256 value);
    event BatchExecuted(uint192 indexed channel, uint64 indexed sequence, uint256 calls);
    event Cancelled(uint192 indexed channel, uint64 indexed sequence);
    event UserOpExecuted(uint256 calls);
    event ReturndataTruncated(address indexed target, uint256 offered, uint256 kept);
    event ConfigSet(uint64 indexed epoch, address owner, Signer[] signers);
    event RotationProposed(bytes32 indexed config, uint256 readyAt);
    event RotationCancelled(bytes32 indexed config);
    event RecoverySet(bytes32 indexed config, uint256 delay);
    event RecoveryProposed(bytes32 indexed config, uint256 readyAt, address by);
    event RecoveryCancelled(bytes32 indexed config);
    event RecoveryModuleSet(address indexed module, bool enabled);
    event CapSet(uint192 indexed channel, uint256 cap);
    event CapProposed(uint192 indexed channel, uint256 cap, uint256 readyAt);
    event PaymentScheduled(uint256 indexed id, uint192 indexed channel, uint256 releaseAt, uint256 calls);
    event PaymentReleased(uint256 indexed id);
    event PaymentCancelled(uint256 indexed id);
    event FreezeSet(address verifier, bytes32 keyHash, bytes32 escape);
    event FreezeProposed(bytes32 indexed what, uint256 readyAt);
    event Frozen(uint64 nonce);
    event Escaped(bytes32 indexed config);

    error Expired();
    error Reentrancy();
    error CallFailed(uint256 index);
    error EmptyBatch();
    error NoSuchRotation();
    error RotationNotReady();
    error BadRotationDelay();
    error ProposalExpired();
    error NotEntryPoint();
    error BadEntryPoint();
    error RecoveryDelayTooShort();
    error NotRecoverySet();
    error NoSuchRecovery();
    error RecoveryNotReady();
    error NotRecoveryModule();
    error OverCap();
    error BadCap();
    error NoSuchChange();
    error NotReady();
    error NoSuchPayment();
    error IsFrozen();
    error NotFrozen();
    error NoFreezeKey();
    error FreezeAuthFailed();
    error NotEscapeSet();

    /// As HybridAccountV3: `proof` signs setupDigest with every key, or v == 0 asks the
    /// deploying contract (HybridDeployer.deployWithProof) for it.
    constructor(address owner_, Signer[] memory signers_, uint256 delay, address entryPoint_,
                Sigs memory proof) {
        if (entryPoint_ != address(0) && entryPoint_.code.length == 0) revert BadEntryPoint();
        if (delay < MIN_ROTATION_DELAY || delay > MAX_ROTATION_DELAY) revert BadRotationDelay();
        HybridAuth.checkSet(owner_, signers_);
        if (proof.v == 0) proof = abi.decode(IProofSource(msg.sender).setupProof(), (Sigs));
        HybridAuth.verifyAll(owner_, signers_, setupDigest(owner_, signers_, delay, entryPoint_), proof);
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

    /// What a NEW set (rotation, recovery or escape target) signs to prove it works.
    function rotationProofDigest(address owner_, Signer[] memory signers_) public view returns (bytes32) {
        return sha256(abi.encode(SETUP_DOMAIN, block.chainid, address(this), configId,
                                 configHash(owner_, signers_)));
    }

    function configHash(address owner_, Signer[] memory signers_) public pure returns (bytes32) {
        return HybridAuth.configHash(owner_, signers_);
    }

    function digest(uint8 kind, uint192 channel, uint64 sequence, uint256 deadline, bytes32 payloadHash)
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
    function _authorise(uint8 kind, Auth calldata a, bytes32 payloadHash) private returns (uint64 sequence) {
        if (block.timestamp > a.deadline) revert Expired();
        sequence = sequences[a.channel];
        HybridAuth.verifyAll(owner, _signers, digest(kind, a.channel, sequence, a.deadline, payloadHash), a.sigs);
        sequences[a.channel] = sequence + 1;
        lastActive = block.timestamp;
    }

    function _notFrozen() private view {
        if (frozen) revert IsFrozen();
    }

    function _notExpired(uint256 readyAt) private view {
        if (block.timestamp > readyAt + PROPOSAL_LIFETIME) revert ProposalExpired();
    }

    function recoveryModules(address module) public view returns (bool) {
        return _modules[epoch][module];
    }

    // -------------------------------------------------------------- spend caps
    /// What `channel` may still send now without waiting: the smaller of its own allowance and
    /// the default one. UNLIMITED when there is no cap.
    function available(uint192 channel) public view returns (uint256 left) {
        left = _left(DEFAULT_CHANNEL);
        if (channel != DEFAULT_CHANNEL) {
            uint256 own = _left(channel);
            if (own < left) left = own;
        }
    }

    function _left(uint192 key) private view returns (uint256) {
        uint256 cap = capOf[key];
        if (cap == 0 || cap == UNLIMITED) return UNLIMITED;
        Bucket memory b = buckets[key];
        if (b.at == 0) return cap;
        uint256 left = uint256(b.left) + (block.timestamp - b.at) * cap / 1 days;
        return left > cap ? cap : left;
    }

    function _charge(uint192 key, uint256 total) private {
        uint256 left = _left(key);
        if (left != UNLIMITED) buckets[key] = Bucket(uint128(left - total), uint64(block.timestamp));
    }

    /// Takes `total` from the default allowance AND the channel's own. Calls with data cannot
    /// be valued: on a capped channel they must be scheduled.
    function _spend(uint192 channel, uint256 total, bool hasData) private {
        uint256 left = available(channel);
        if (left == UNLIMITED) return;
        if (hasData || total > left) revert OverCap();
        _charge(DEFAULT_CHANNEL, total);
        if (channel != DEFAULT_CHANNEL) _charge(channel, total);
    }

    function _spendAll(uint192 channel, Call[] calldata cs) private {
        uint256 total;
        bool hasData;
        for (uint256 i; i < cs.length; ++i) {
            total += cs[i].value;
            hasData = hasData || cs[i].data.length != 0;
        }
        _spend(channel, total, hasData);
    }

    /// `cap` refills per 24 hours; 0 or UNLIMITED = no cap of its own. A channel cap comes on top
    /// of the default cap and never replaces it. Not above the cap in force (the channel's own,
    /// or else the default): immediate. Anything else: waits rotationDelay, then applyCap.
    function setCap(uint192 channel, uint256 cap, Auth calldata a) external {
        _enter();
        _notFrozen();
        if (cap > MAX_CAP && cap != UNLIMITED) revert BadCap();
        _authorise(KIND_SET_CAP, a, sha256(abi.encode(channel, cap)));
        uint256 now_ = capOf[channel];
        if (now_ == 0) now_ = capOf[DEFAULT_CHANNEL];
        if (now_ == 0) now_ = UNLIMITED;
        if (cap != 0 && cap <= now_) {
            _applyCap(channel, cap);
        } else {
            uint64 at = uint64(block.timestamp + rotationDelay);
            pendingCap[channel] = Pending(sha256(abi.encode(cap)), at, epoch);
            emit CapProposed(channel, cap, at);
        }
        _leave();
    }

    function applyCap(uint192 channel, uint256 cap) external {
        _enter();
        _notFrozen();
        Pending memory p = pendingCap[channel];
        if (p.what == bytes32(0) || p.what != sha256(abi.encode(cap)) || p.epoch != epoch) revert NoSuchChange();
        if (block.timestamp < p.readyAt) revert NotReady();
        _notExpired(p.readyAt);
        _applyCap(channel, cap);
        _leave();
    }

    function _applyCap(uint192 channel, uint256 cap) private {
        delete pendingCap[channel];
        capOf[channel] = cap;
        emit CapSet(channel, cap);
    }

    // ---------------------------------------------------------------- payments
    function execute(Call calldata c, Auth calldata a) external returns (bytes memory result) {
        _enter();
        _notFrozen();
        uint64 sequence = _authorise(KIND_EXECUTE, a, callHash(c));
        _spend(a.channel, c.value, c.data.length != 0);
        result = _call(c, 0);
        emit Executed(a.channel, sequence, c.target, c.value);
        _leave();
    }

    function executeBatch(Call[] calldata cs, Auth calldata a) external {
        if (cs.length == 0) revert EmptyBatch();
        _enter();
        _notFrozen();
        uint64 sequence = _authorise(KIND_BATCH, a, batchHash(cs));
        _spendAll(a.channel, cs);
        for (uint256 i; i < cs.length; ++i) _call(cs[i], i);
        emit BatchExecuted(a.channel, sequence, cs.length);
        _leave();
    }

    function cancel(Auth calldata a) external {
        _enter();
        emit Cancelled(a.channel, _authorise(KIND_CANCEL, a, bytes32(0)));
        _leave();
    }

    // ------------------------------------------------- delayed payments (undo)
    /// Signed over sha256(abi.encode(batchHash(cs), releaseAt)). Released less than
    /// rotationDelay ahead, it spends from the channel's cap now, like a direct payment.
    function schedule(Call[] calldata cs, uint64 releaseAt, Auth calldata a) external returns (uint256 id) {
        if (cs.length == 0) revert EmptyBatch();
        _enter();
        _notFrozen();
        bytes32 h = batchHash(cs);
        _authorise(KIND_SCHEDULE, a, sha256(abi.encode(h, releaseAt)));
        if (releaseAt < block.timestamp + rotationDelay) _spendAll(a.channel, cs);
        id = ++scheduledCount;
        scheduled[id] = Scheduled(h, releaseAt, epoch);
        emit PaymentScheduled(id, a.channel, releaseAt, cs.length);
        _leave();
    }

    /// The signer set takes a scheduled payment back before it is released.
    function cancelScheduled(uint256 id, Auth calldata a) external {
        _enter();
        if (scheduled[id].callsHash == bytes32(0)) revert NoSuchPayment();
        _authorise(KIND_CANCEL_SCHEDULED, a, bytes32(id));
        delete scheduled[id];
        emit PaymentCancelled(id);
        _leave();
    }

    /// Anyone may release a scheduled payment after its time, while the set that signed it
    /// is still the wallet's and the wallet is not frozen.
    function release(uint256 id, Call[] calldata cs) external {
        _enter();
        _notFrozen();
        Scheduled memory s = scheduled[id];
        if (s.callsHash == bytes32(0) || s.callsHash != batchHash(cs) || s.epoch != epoch) revert NoSuchPayment();
        if (block.timestamp < s.releaseAt) revert NotReady();
        delete scheduled[id];
        for (uint256 i; i < cs.length; ++i) _call(cs[i], i);
        emit PaymentReleased(id);
        _leave();
    }

    // ---------------------------------------------------------- signer changes
    function proposeRotation(address newOwner, Signer[] calldata next, Auth calldata a, Sigs calldata proof)
        external
    {
        _enter();
        bytes32 h = configHash(newOwner, next);
        _authorise(KIND_ROTATE, a, h);
        HybridAuth.checkSet(newOwner, next);
        HybridAuth.verifyAll(newOwner, next, rotationProofDigest(newOwner, next), proof);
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

    function applyRotation(address newOwner, Signer[] calldata next) external {
        _enter();
        if (pendingConfig == bytes32(0) || configHash(newOwner, next) != pendingConfig) revert NoSuchRotation();
        if (block.timestamp < pendingReadyAt) revert RotationNotReady();
        _notExpired(pendingReadyAt);
        _setConfig(epoch + 1, newOwner, next);
        _leave();
    }

    // --------------------------------------------------------------- recovery
    function recoveryProofDigest(bytes32 config, uint256 delay) public view returns (bytes32) {
        return sha256(abi.encode(SETUP_DOMAIN, block.chainid, address(this), configId, config, delay,
                                 KIND_SET_RECOVERY));
    }

    function setRecovery(address recOwner, Signer[] calldata recSet, uint256 delay, Auth calldata a,
                         Sigs calldata proof) external {
        _enter();
        _notFrozen();
        bytes32 config;
        if (recOwner != address(0) || recSet.length != 0) {
            config = configHash(recOwner, recSet);
            if (delay < MIN_RECOVERY_DELAY) revert RecoveryDelayTooShort();
            HybridAuth.checkSet(recOwner, recSet);
            HybridAuth.verifyAll(recOwner, recSet, recoveryProofDigest(config, delay), proof);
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

    function proposeRecovery(address recOwner, Signer[] calldata recSet, address newOwner,
                             Signer[] calldata next, uint256 deadline, Sigs calldata approval,
                             Sigs calldata proof) external {
        _enter();
        if (recoveryConfig == bytes32(0) || configHash(recOwner, recSet) != recoveryConfig) revert NotRecoverySet();
        if (block.timestamp > deadline) revert Expired();
        bytes32 h = configHash(newOwner, next);
        HybridAuth.verifyAll(recOwner, recSet, digest(KIND_RECOVER, 0, recoverySequence, deadline, h), approval);
        ++recoverySequence;
        _proposeRecovery(newOwner, next, proof, recoveryDelay, false);
        _leave();
    }

    /// An enabled module (GuardianRecovery, InheritanceRecovery) proposes a recovery. It waits
    /// at least MIN_RECOVERY_DELAY and the current set can cancel it, like any other.
    /// `ifInactive`: any later action of the current set voids it (inheritance).
    function proposeRecoveryFromModule(address newOwner, Signer[] calldata next, Sigs calldata proof, bool ifInactive)
        external
    {
        _enter();
        if (!recoveryModules(msg.sender)) revert NotRecoveryModule();
        _proposeRecovery(newOwner, next, proof,
                         recoveryDelay > MIN_RECOVERY_DELAY ? recoveryDelay : MIN_RECOVERY_DELAY, ifInactive);
        _leave();
    }

    function setRecoveryModule(address module, bool enabled, Auth calldata a) external {
        _enter();
        _notFrozen();
        if (enabled && module.code.length == 0) revert NotRecoveryModule();
        _authorise(KIND_SET_MODULE, a, sha256(abi.encode(module, enabled)));
        _modules[epoch][module] = enabled;
        emit RecoveryModuleSet(module, enabled);
        _leave();
    }

    function _proposeRecovery(address newOwner, Signer[] calldata next, Sigs calldata proof, uint256 delay,
                              bool ifInactive) private {
        HybridAuth.checkSet(newOwner, next);
        HybridAuth.verifyAll(newOwner, next, rotationProofDigest(newOwner, next), proof);
        bytes32 h = configHash(newOwner, next);
        pendingRecovery = h;
        recoveryReadyAt = block.timestamp + delay;
        _claimedAt = ifInactive ? block.timestamp : 0;
        emit RecoveryProposed(h, recoveryReadyAt, msg.sender);
    }

    function cancelRecovery(Auth calldata a) external {
        _enter();
        bytes32 h = pendingRecovery;
        if (h == bytes32(0)) revert NoSuchRecovery();
        _authorise(KIND_CANCEL_RECOVERY, a, h);
        _dropRecovery();
        emit RecoveryCancelled(h);
        _leave();
    }

    function applyRecovery(address newOwner, Signer[] calldata next) external {
        _enter();
        if (pendingRecovery == bytes32(0) || configHash(newOwner, next) != pendingRecovery) revert NoSuchRecovery();
        if (_claimedAt != 0 && lastActive >= _claimedAt) revert NoSuchRecovery(); // the owner is back
        if (block.timestamp < recoveryReadyAt) revert RecoveryNotReady();
        _notExpired(recoveryReadyAt);
        _setConfig(epoch + 1, newOwner, next);
        _leave();
    }

    function _dropRecovery() private {
        delete pendingRecovery;
        delete recoveryReadyAt;
        delete _claimedAt;
    }

    // ------------------------------------------------------------- freeze key
    /// What the freeze key signs to freeze the wallet. Independent of the signer set, so a
    /// freeze signature can be made in advance and handed to a watcher. Works once.
    function freezeDigest() public view returns (bytes32) {
        return sha256(abi.encode(FREEZE_DOMAIN, block.chainid, address(this), freezeNonce));
    }

    /// What the freeze key and the escape set sign to prove they work before they are set.
    function freezeSetupDigest(address verifier, bytes32 keyHash, bytes32 escapeHash) public view returns (bytes32) {
        return sha256(abi.encode(SETUP_DOMAIN, block.chainid, address(this), configId, verifier, keyHash, escapeHash,
                                 KIND_SET_FREEZE));
    }

    /// Sets the freeze key and the escape set, or (all zero) removes them. Signed by the
    /// current set over sha256(abi.encode(verifier, keyHash, escape)). Proofs: `freezeSig`
    /// by the freeze key and `escapeProof` by the escape set, over freezeSetupDigest.
    /// Always waits the rotation delay (applyFreeze), also the first time: an escape set can
    /// take the wallet at once, so setting one is as strong as a rotation. Allowed while
    /// frozen, so that a leaked freeze key can be replaced or removed.
    function setFreeze(IPQVerifier verifier, bytes calldata freezeKey, bytes calldata freezeSig,
                       address escOwner, Signer[] calldata escSet, Sigs calldata escapeProof, Auth calldata a)
        external
    {
        _enter();
        bytes32 keyHash;
        bytes32 escapeHash;
        if (address(verifier) != address(0)) {
            keyHash = keccak256(freezeKey);
            escapeHash = configHash(escOwner, escSet);
            HybridAuth.checkSet(escOwner, escSet);
            bytes32 d = freezeSetupDigest(address(verifier), keyHash, escapeHash);
            if (!verifier.verify(freezeKey, d, freezeSig)) revert FreezeAuthFailed();
            HybridAuth.verifyAll(escOwner, escSet, d, escapeProof);
        }
        bytes32 what = sha256(abi.encode(verifier, keyHash, escapeHash));
        _authorise(KIND_SET_FREEZE, a, what);
        uint64 at = uint64(block.timestamp + rotationDelay);
        pendingFreeze = Pending(what, at, epoch);
        emit FreezeProposed(what, at);
        _leave();
    }

    function applyFreeze(IPQVerifier verifier, bytes32 keyHash, bytes32 escapeHash) external {
        _enter();
        Pending memory p = pendingFreeze;
        if (p.what == bytes32(0) || p.what != sha256(abi.encode(verifier, keyHash, escapeHash)) || p.epoch != epoch) {
            revert NoSuchChange();
        }
        if (block.timestamp < p.readyAt) revert NotReady();
        _notExpired(p.readyAt);
        delete pendingFreeze;
        freezeVerifier = verifier;
        freezeKeyHash = keyHash;
        escapeConfig = escapeHash;
        emit FreezeSet(address(verifier), keyHash, escapeHash);
        _leave();
    }

    /// One signature of the freeze key freezes the wallet. Nothing else.
    function freeze(bytes calldata key, bytes calldata sig) external {
        _enter();
        if (freezeKeyHash == bytes32(0)) revert NoFreezeKey();
        if (frozen) revert IsFrozen();
        if (keccak256(key) != freezeKeyHash || !freezeVerifier.verify(key, freezeDigest(), sig)) {
            revert FreezeAuthFailed();
        }
        frozen = true;
        emit Frozen(freezeNonce++);
        _leave();
    }

    /// Frozen only: changes at once to the pre-committed escape set, which proves possession
    /// over rotationProofDigest. The escape commitment is used up; the freeze key stays.
    function escape(address newOwner, Signer[] calldata next, Sigs calldata proof) external {
        _enter();
        if (!frozen) revert NotFrozen();
        bytes32 h = configHash(newOwner, next);
        if (h != escapeConfig) revert NotEscapeSet();
        HybridAuth.checkSet(newOwner, next);
        HybridAuth.verifyAll(newOwner, next, rotationProofDigest(newOwner, next), proof);
        _setConfig(epoch + 1, newOwner, next);
        emit Escaped(h);
        _leave();
    }

    /// Every change of the set goes through here. Ends a freeze, voids everything waiting and
    /// every way in that the old set may have prepared (modules are kept per epoch).
    function _setConfig(uint64 epoch_, address owner_, Signer[] memory set) private {
        delete pendingConfig;
        delete pendingReadyAt;
        _dropRecovery();
        delete recoveryConfig;
        delete recoveryDelay;
        delete escapeConfig;
        frozen = false;
        epoch = epoch_;
        owner = owner_;
        delete _signers;
        for (uint256 i; i < set.length; ++i) _signers.push(set[i]);
        configId = sha256(abi.encode(epoch_, owner_, set));
        lastActive = block.timestamp;
        emit ConfigSet(epoch_, owner_, set);
    }

    // --------------------------------------------------------------- ERC-1271
    function messageDigest(bytes32 hash) public view returns (bytes32) {
        return digest(KIND_MESSAGE, 0, 0, 0, hash);
    }

    /// 0 while frozen, and while a default cap is set: a signed message (a permit, an
    /// order) can move tokens without passing through the cap or the freeze.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (frozen || capOf[DEFAULT_CHANNEL] != 0) return bytes4(0);
        try this.checkSigs(messageDigest(hash), signature) {
            return ERC1271_MAGIC;
        } catch {
            return bytes4(0);
        }
    }

    function checkSigs(bytes32 h, bytes calldata signature) external view {
        HybridAuth.verifyAll(owner, _signers, h, abi.decode(signature, (Sigs)));
    }

    // --------------------------------------------------------------- ERC-4337
    function userOpDigest(bytes32 userOpHash) public view returns (bytes32) {
        return digest(KIND_USEROP, 0, 0, 0, userOpHash);
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external returns (uint256 failed)
    {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        if (frozen) failed = 1;
        else {
            try this.checkSigs(userOpDigest(userOpHash), op.signature) { lastActive = block.timestamp; }
            catch { failed = 1; }
        }
        if (missingAccountFunds != 0) {
            // Gas is money that leaves the wallet: it counts against the caps.
            if (missingAccountFunds > available(USEROP_CHANNEL)) return 1;
            _spend(USEROP_CHANNEL, missingAccountFunds, false);
            (bool paid,) = msg.sender.call{value: missingAccountFunds}("");
            paid;
        }
    }

    /// Spends from USEROP_CHANNEL's cap (the default one unless it has its own).
    function executeUserOp(Call[] calldata cs) external {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        if (cs.length == 0) revert EmptyBatch();
        _enter();
        _notFrozen();
        _spendAll(USEROP_CHANNEL, cs);
        for (uint256 i; i < cs.length; ++i) _call(cs[i], i);
        emit UserOpExecuted(cs.length);
        _leave();
    }

    // -------------------------------------------------------- receiving tokens
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external pure returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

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
