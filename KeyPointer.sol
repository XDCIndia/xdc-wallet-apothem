// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IPQVerifier} from "./PQVerifiers.sol";

/// @title KeyStore
/// @notice Stores a post-quantum public key once, as the code of a new contract (SSTORE2:
///         a STOP byte, then the key), so payments need not carry it in calldata every time.
contract KeyStore {
    event Stored(address indexed pointer, bytes32 indexed keyHash);

    function store(bytes calldata key) external returns (address pointer) {
        // PUSH2 size, DUP1, PUSH1 10, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN; then 0x00 || key
        bytes memory code = abi.encodePacked(hex"61", uint16(key.length + 1), hex"80600a3d393df3", hex"00", key);
        assembly ("memory-safe") {
            pointer := create(0, add(code, 0x20), mload(code))
        }
        require(pointer != address(0), "store failed");
        emit Stored(pointer, keccak256(key));
    }
}

/// @title KeyPointerVerifier
/// @notice Puts a KeyStore pointer in front of any IPQVerifier. The "key" the wallet sees is
///         52 bytes: pointer (20) || keccak256(real key) (32). The wallet's keyHash is
///         keccak256 of those 52 bytes, so it binds both the pointer and the real key, and the
///         key read from the pointer must hash to the embedded value: code swapped in at the
///         same address (possible on chains without EIP-6780) is refused, not trusted.
///         Saves about 1,900 calldata bytes per ML-DSA-65 signer and payment.
contract KeyPointerVerifier is IPQVerifier {
    IPQVerifier public immutable inner;

    constructor(IPQVerifier inner_) {
        require(address(inner_).code.length != 0, "bad verifier");
        inner = inner_;
    }

    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig) external view returns (bool) {
        if (pk.length != 52) return false;
        address pointer = address(bytes20(pk[:20]));
        bytes32 want = bytes32(pk[20:52]);
        uint256 size = pointer.code.length;
        if (size < 2) return false;
        bytes memory key = new bytes(size - 1);
        assembly ("memory-safe") {
            extcodecopy(pointer, add(key, 0x20), 1, sub(size, 1))
        }
        if (keccak256(key) != want) return false;
        (bool ok, bytes memory out) = address(inner).staticcall(abi.encodeCall(IPQVerifier.verify, (key, digest, sig)));
        return ok && out.length == 32 && abi.decode(out, (bool));
    }
}
