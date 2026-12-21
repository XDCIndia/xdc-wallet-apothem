// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PackedUserOperation} from "./HybridAccountV3.sol";

interface IEntryPointStake {
    function depositTo(address account) external payable;
    function withdrawTo(address payable to, uint256 amount) external;
    function addStake(uint32 unstakeDelaySec) external payable;
    function unlockStake() external;
    function withdrawStake(address payable to) external;
}

/// @title VerifyingPaymaster
/// @notice A minimal ERC-4337 v0.7 paymaster: it pays the gas of operations its `signer`
///         approved off chain, within a time window. UNAUDITED, TESTNET ONLY.
///
/// paymasterAndData = paymaster (20) || verificationGasLimit (16) || postOpGasLimit (16)
///                    || validUntil (6) || validAfter (6) || signature (65)
///
/// The signature covers every field of the operation that decides what it does and costs,
/// the chain, this paymaster and the window; not its own bytes and not the account's
/// signature. The sponsor key is ECDSA: a quantum attacker could only spend this
/// paymaster's deposit on gas. The accounts it sponsors still need all their own signatures.
contract VerifyingPaymaster {
    uint256 private constant HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    uint256 private constant DATA = 52; // where paymaster data starts in paymasterAndData

    address public immutable entryPoint;
    address public owner;
    address public signer;

    error NotEntryPoint();
    error NotOwner();
    error BadPaymasterData();

    constructor(address entryPoint_, address owner_, address signer_) {
        require(entryPoint_.code.length != 0 && owner_ != address(0) && signer_ != address(0), "bad args");
        entryPoint = entryPoint_;
        owner = owner_;
        signer = signer_;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    function getHash(PackedUserOperation calldata op, uint48 validUntil, uint48 validAfter)
        public view returns (bytes32)
    {
        return keccak256(abi.encode(
            op.sender, op.nonce, keccak256(op.initCode), keccak256(op.callData), op.accountGasLimits,
            bytes32(op.paymasterAndData[20:DATA]), op.preVerificationGas, op.gasFees,
            block.chainid, address(this), validUntil, validAfter));
    }

    /// A bad signature is reported (bit 0), not reverted, as ERC-4337 asks; malformed data reverts.
    function validatePaymasterUserOp(PackedUserOperation calldata op, bytes32, uint256)
        external view returns (bytes memory context, uint256 validationData)
    {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        bytes calldata d = op.paymasterAndData;
        if (d.length != DATA + 12 + 65) revert BadPaymasterData();
        uint48 validUntil = uint48(bytes6(d[DATA:DATA + 6]));
        uint48 validAfter = uint48(bytes6(d[DATA + 6:DATA + 12]));
        bytes32 r = bytes32(d[DATA + 12:DATA + 44]);
        bytes32 s = bytes32(d[DATA + 44:DATA + 76]);
        uint8 v = uint8(d[DATA + 76]);
        bool bad = uint256(s) > HALF_ORDER || (v != 27 && v != 28)
            || ecrecover(getHash(op, validUntil, validAfter), v, r, s) != signer;
        validationData = (bad ? 1 : 0) | (uint256(validUntil) << 160) | (uint256(validAfter) << 208);
        context = "";
    }

    function postOp(uint8, bytes calldata, uint256, uint256) external view {
        if (msg.sender != entryPoint) revert NotEntryPoint();
    }

    function deposit() external payable { IEntryPointStake(entryPoint).depositTo{value: msg.value}(address(this)); }
    function withdrawTo(address payable to, uint256 amount) external onlyOwner { IEntryPointStake(entryPoint).withdrawTo(to, amount); }
    function addStake(uint32 delay) external payable onlyOwner { IEntryPointStake(entryPoint).addStake{value: msg.value}(delay); }
    function unlockStake() external onlyOwner { IEntryPointStake(entryPoint).unlockStake(); }
    function withdrawStake(address payable to) external onlyOwner { IEntryPointStake(entryPoint).withdrawStake(to); }
    function setSigner(address s) external onlyOwner { require(s != address(0)); signer = s; }
    function setOwner(address o) external onlyOwner { require(o != address(0)); owner = o; }
}
