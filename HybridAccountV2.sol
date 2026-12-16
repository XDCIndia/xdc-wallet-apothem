// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title HybridAccountV2
/// @notice HybridAccount with the features that comparable post-quantum wallets
///         already ship, and with the four defects found in v1 closed.
///
/// Still the same core idea as v1: funds move only when BOTH an ECDSA signature
/// and an ML-DSA-65 signature cover the same SHA-256 digest. Everything below is
/// additive to that.
///
/// What changed, and where the idea came from:
///
///  1. NONCE CHANNELS (ERC-4337 v0.7/v0.8 two-dimensional nonces, as used by
///     dispectralabs/standhaft and dilukangelosl/quanta). v1 had a single
///     sequential nonce, so one reverting recipient froze every later payment the
///     owner had already signed. Sequences are now per channel: a wedged channel
///     cannot block any other.
///
///  2. CANCEL. v1 had no way to invalidate a signed payment. `cancel` bumps a
///     channel's sequence under the same two signatures, so an authorisation can
///     be retired without needing the recipient to cooperate.
///
///  3. BOUNDED RETURNDATA. v1 copied the callee's entire returndata into memory,
///     letting a hostile recipient burn the relayer's gas quadratically. Copying
///     is capped at MAX_RETURNDATA bytes.
///
///  4. REENTRANCY GUARD, in transient storage (EIP-1153). v1 let a recipient
///     reenter and pull later pre-signed payments forward.
///
///  5. BATCH EXECUTION (standhaft's Vault, nirholas/pq-agent-wallets'
///     PQAgentAccount). One authorisation, several calls, all or nothing.
///
///  6. PRECOMPILE FIRST, VERIFIER FALLBACK (nirholas/pq-agent-wallets, for
///     BEP-736's 0x71; the input order here is XDC's, not BNB's). Chains with a native ML-DSA precompile verify for a few
///     thousand gas instead of ~2M in Solidity. The precompile's verdict is final
///     when it answers at all; the Solidity verifier is used only where the
///     precompile is absent. That ordering matters: falling back whenever the
///     precompile says "no" would turn it into a downgrade oracle.
///
///  7. HONEST KEY COMMITMENT (standhaft commits to keccak256 of the public key;
///     multivmlabs/pq-smart-wallet stores the key itself). v1's adapter hashed the
///     raw 1,952-byte key into `pkHash` but verified against a separately supplied
///     40,320-byte expansion, and nothing tied the two together -- an adapter could
///     advertise one key and verify with another. Here the commitment covers
///     exactly the bytes handed to the verifier, so the thing checked and the thing
///     used cannot diverge. `rawKeyLabel` is kept for humans and is clearly marked
///     advisory rather than enforced.
///
///  8. ERC-1271 (nirholas/pq-agent-wallets). Lets the account sign messages for
///     contracts that ask, without a transaction.
///
/// Deliberately NOT adopted: quanta's guardian/device recovery and standhaft's
/// factory. Both are real features, but recovery changes the trust model ("both
/// signatures, always") and deserves its own decision rather than arriving as a
/// side effect of this change.
contract HybridAccountV2 {
    // --------------------------------------------------------------- constants
    bytes32 private constant DOMAIN = sha256("XDC-HybridAccount-Payment-v2");
    uint256 private constant HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// Operation kinds, so an authorisation for one shape can never be replayed
    /// as another.
    uint8 private constant KIND_EXECUTE = 1;
    uint8 private constant KIND_BATCH = 2;
    uint8 private constant KIND_CANCEL = 3;

    /// Most returndata copied back from a call. A recipient may return more; the
    /// excess is dropped rather than paid for.
    uint256 public constant MAX_RETURNDATA = 1024;

    uint256 private constant SIG_LENGTH = 3309; // ML-DSA-65, FIPS 204
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;

    /// Transient slot for the reentrancy guard (EIP-1153).
    bytes32 private constant GUARD_SLOT =
        keccak256("XDC-HybridAccountV2.guard");

    // --------------------------------------------------------------- immutables
    address public immutable classicalOwner;

    /// Solidity ML-DSA-65 verifier. Used when `pqPrecompile` does not answer.
    IMLDSA65 public immutable verifier;

    /// Native ML-DSA-65 precompile, or address(0) if this chain has none.
    address public immutable pqPrecompile;

    /// keccak256 of the EXACT bytes passed to the verifier as the public key.
    /// This is the binding that matters, and it is enforced on every verify.
    bytes32 public immutable pqKeyCommitment;

    /// keccak256 of the raw 1,952-byte FIPS 204 key, for humans and indexers.
    /// ADVISORY ONLY: nothing on chain can prove it describes the same key as
    /// `pqKeyCommitment`, because that would require redoing the key expansion
    /// on chain. Check it off chain before trusting a deployment.
    bytes32 public immutable rawKeyLabel;

    // ------------------------------------------------------------------- state
    /// channel => next sequence number. Channels are independent.
    mapping(uint192 => uint64) public sequences;

    // ------------------------------------------------------------------ events
    event Executed(uint192 indexed channel, uint64 indexed sequence, address indexed target,
                   uint256 value, bool precompileUsed);
    event BatchExecuted(uint192 indexed channel, uint64 indexed sequence, uint256 calls);
    event Cancelled(uint192 indexed channel, uint64 indexed sequence);
    event ReturndataTruncated(address indexed target, uint256 offered, uint256 kept);

    // ------------------------------------------------------------------ errors
    error Expired();
    error BadSignatureLength();
    error NonCanonicalS();
    error WrongKey();
    error ClassicalAuthFailed();
    error QuantumAuthFailed();
    error Reentrancy();
    error CallFailed(uint256 index);
    error EmptyBatch();

    // ------------------------------------------------------------------ types
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    /// Everything needed to authorise one operation.
    struct Auth {
        uint192 channel;
        uint256 deadline;
        uint8 v;
        bytes32 r;
        bytes32 s;
        bytes pqKey; // the exact key bytes the verifier consumes
        bytes sig;   // ML-DSA-65 signature, 3,309 bytes
    }

    constructor(
        address owner,
        IMLDSA65 pqVerifier,
        address precompile,
        bytes memory verifierKeyBlob,
        bytes32 rawKeyLabel_
    ) {
        require(owner != address(0) && address(pqVerifier) != address(0), "bad args");
        require(verifierKeyBlob.length != 0, "empty key");
        classicalOwner = owner;
        verifier = pqVerifier;
        pqPrecompile = precompile;
        pqKeyCommitment = keccak256(verifierKeyBlob);
        rawKeyLabel = rawKeyLabel_;
    }

    receive() external payable {}

    // ------------------------------------------------------------------ digest
    function digest(uint8 kind, uint192 channel, uint64 sequence, uint256 deadline,
                    bytes32 payloadHash)
        public view returns (bytes32)
    {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), kind, channel,
                                 sequence, deadline, payloadHash));
    }

    function callHash(Call calldata c) public pure returns (bytes32) {
        return sha256(abi.encode(c.target, c.value, sha256(c.data)));
    }

    function batchHash(Call[] calldata cs) public pure returns (bytes32) {
        bytes32[] memory each = new bytes32[](cs.length);
        for (uint256 i; i < cs.length; ++i) each[i] = callHash(cs[i]);
        return sha256(abi.encode(each));
    }

    // --------------------------------------------------------------- authorise
    function _authorise(uint8 kind, Auth calldata a, bytes32 payloadHash)
        private returns (uint64 sequence, bool viaPrecompile)
    {
        if (block.timestamp > a.deadline) revert Expired();
        if (a.sig.length != SIG_LENGTH) revert BadSignatureLength();
        if (a.v != 27 && a.v != 28) revert NonCanonicalS();
        if (uint256(a.s) > HALF_ORDER) revert NonCanonicalS();

        // The key must be the one this account committed to. Because the
        // commitment covers the same bytes that go to the verifier, the checked
        // key and the used key are the same object by construction.
        if (keccak256(a.pqKey) != pqKeyCommitment) revert WrongKey();

        sequence = sequences[a.channel];
        bytes32 h = digest(kind, a.channel, sequence, a.deadline, payloadHash);

        if (ecrecover(h, a.v, a.r, a.s) != classicalOwner) revert ClassicalAuthFailed();

        bool ok;
        (ok, viaPrecompile) = _verifyQuantum(a.pqKey, h, a.sig);
        if (!ok) revert QuantumAuthFailed();

        sequences[a.channel] = sequence + 1;
    }

    /// Try the native precompile first; its verdict is FINAL whenever it answers.
    /// Only a chain without the precompile (no answer at all) falls through to the
    /// Solidity verifier.
    ///
    /// Input is pk || sig || msg, the format of XDC's 0x0113. A precompile that
    /// expects another order (BNB's takes pk || msg || sig) would answer "invalid"
    /// to every signature, and because the answer is final the funds would be
    /// locked. Do not configure one here; HybridAccountV3 supports both orders and
    /// refuses to deploy unless a real signature verifies.
    function _verifyQuantum(bytes memory pqKey, bytes32 h, bytes memory sig)
        private view returns (bool ok, bool viaPrecompile)
    {
        address pc = pqPrecompile;
        if (pc != address(0)) {
            (bool called, bytes memory out) =
                pc.staticcall(abi.encodePacked(pqKey, sig, h));
            if (called && out.length == 32) {
                return (abi.decode(out, (uint256)) == 1, true);
            }
        }
        return (verifier.verify(pqKey, h, sig), false);
    }

    // ----------------------------------------------------------------- execute
    function execute(Call calldata c, Auth calldata a)
        external returns (bytes memory result)
    {
        _enter();
        (uint64 sequence, bool viaPrecompile) = _authorise(KIND_EXECUTE, a, callHash(c));
        result = _call(c, 0);
        emit Executed(a.channel, sequence, c.target, c.value, viaPrecompile);
        _leave();
    }

    function executeBatch(Call[] calldata cs, Auth calldata a) external {
        if (cs.length == 0) revert EmptyBatch();
        _enter();
        (uint64 sequence,) = _authorise(KIND_BATCH, a, batchHash(cs));
        for (uint256 i; i < cs.length; ++i) _call(cs[i], i);
        emit BatchExecuted(a.channel, sequence, cs.length);
        _leave();
    }

    /// Retire the current sequence number of a channel without calling anyone.
    /// This is how a stuck or unwanted authorisation is invalidated.
    function cancel(Auth calldata a) external {
        _enter();
        (uint64 sequence,) = _authorise(KIND_CANCEL, a, bytes32(0));
        emit Cancelled(a.channel, sequence);
        _leave();
    }

    // -------------------------------------------------------------- ERC-1271
    function isValidSignature(bytes32 hash, bytes calldata signature)
        external view returns (bytes4)
    {
        // signature = abi.encode(v, r, s, pqKey, sig)
        (uint8 v, bytes32 r, bytes32 s, bytes memory pqKey, bytes memory sig) =
            abi.decode(signature, (uint8, bytes32, bytes32, bytes, bytes));
        if (sig.length != SIG_LENGTH) return bytes4(0);
        if (v != 27 && v != 28) return bytes4(0);
        if (uint256(s) > HALF_ORDER) return bytes4(0);
        if (keccak256(pqKey) != pqKeyCommitment) return bytes4(0);
        if (ecrecover(hash, v, r, s) != classicalOwner) return bytes4(0);
        (bool ok,) = _verifyQuantum(pqKey, hash, sig);
        if (!ok) return bytes4(0);
        return ERC1271_MAGIC;
    }

    // --------------------------------------------------------------- internals
    /// Performs the call and copies back at most MAX_RETURNDATA bytes.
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

interface IMLDSA65 {
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig)
        external view returns (bool);
}
