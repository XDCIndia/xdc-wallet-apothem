// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Proposed ABI. Instantiate only with an independently verified, immutable verifier.
interface IMLDSA65 {
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig)
        external view returns (bool);
}

/// Minimal account: one ECDSA and one ML-DSA-65 key, fixed for life, one payment queue.
/// Prefer HybridAccountV3, which can also change keys, recover, and run separate queues.
contract HybridAccount {
    bytes32 private constant DOMAIN = sha256("XDC-HybridAccount-Payment-v1");
    bytes32 private constant CANCEL_DOMAIN = sha256("XDC-HybridAccount-Cancel-v1");
    uint256 public constant MAX_RETURNDATA = 1024;
    uint256 private constant HALF_ORDER =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    address public immutable classicalOwner;
    IMLDSA65 public immutable verifier;
    bytes private pqKey;
    uint256 public nonce;
    bool private busy;
    event Executed(uint256 indexed nonceUsed, address indexed recipient, uint256 amount);
    event Cancelled(uint256 indexed nonceUsed);

    constructor(address owner, IMLDSA65 pqVerifier, bytes memory publicKey) {
        require(owner != address(0) && address(pqVerifier) != address(0));
        require(publicKey.length == 1952);
        classicalOwner = owner;
        verifier = pqVerifier;
        pqKey = publicKey;
    }

    receive() external payable {}

    struct Payment { address recipient; uint256 amount; uint256 deadline; bytes data; }

    function digest(Payment calldata p, uint256 sequence) public view returns (bytes32) {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), sequence,
            p.recipient, p.amount, p.deadline, sha256(p.data)));
    }

    /// What both keys sign to give up the payment at `sequence`.
    function cancelDigest(uint256 sequence, uint256 deadline) public view returns (bytes32) {
        return sha256(abi.encode(CANCEL_DOMAIN, block.chainid, address(this), sequence, deadline));
    }

    function _check(bytes32 hash, uint8 v, bytes32 r, bytes32 s, bytes calldata sig) private view {
        require(sig.length == 3309 && (v == 27 || v == 28) && uint256(s) <= HALF_ORDER);
        require(ecrecover(hash, v, r, s) == classicalOwner);
        require(verifier.verify(pqKey, hash, sig));
    }

    /// Skips the current payment, for example one whose recipient always reverts, so
    /// that the payments signed after it can run. Needs both signatures.
    function cancel(uint256 deadline, uint8 v, bytes32 r, bytes32 s, bytes calldata sig) external {
        require(!busy && block.timestamp <= deadline);
        uint256 sequence = nonce;
        _check(cancelDigest(sequence, deadline), v, r, s, sig);
        nonce = sequence + 1;
        emit Cancelled(sequence);
    }

    /// Returns at most MAX_RETURNDATA bytes of what the recipient returned.
    function execute(Payment calldata p, uint8 v, bytes32 r, bytes32 s, bytes calldata sig)
        external returns (bytes memory result)
    {
        // A recipient may not start the next signed payment from inside this one.
        require(!busy && block.timestamp <= p.deadline);
        uint256 sequence = nonce;
        _check(digest(p, sequence), v, r, s, sig);
        nonce = sequence + 1;
        busy = true;
        address to = p.recipient;
        uint256 amount = p.amount;
        bytes memory data = p.data;
        bool ok;
        assembly ("memory-safe") {
            ok := call(gas(), to, amount, add(data, 0x20), mload(data), 0, 0)
            let size := returndatasize()
            if gt(size, MAX_RETURNDATA) { size := MAX_RETURNDATA }
            result := mload(0x40)
            mstore(result, size)
            returndatacopy(add(result, 0x20), 0, size)
            mstore(0x40, add(add(result, 0x20), and(add(size, 0x1f), not(0x1f))))
        }
        require(ok, "call failed");
        busy = false;
        emit Executed(sequence, to, amount);
    }
}
