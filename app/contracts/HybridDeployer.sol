// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title HybridDeployer
/// @notice Deploys a wallet at an address that is known beforehand, so it can be
///         funded first, or deployed by an ERC-4337 EntryPoint on its first use.
///
/// The address depends on the salt and on every byte of `initCode`, which holds the
/// owner, signers, delay and EntryPoint, and with `deploy` also the setup proof.
/// Anyone may deploy, but only that exact wallet can ever appear there.
///
/// Two ways in:
///  - deploy(salt, initCode): the proof is inside initCode. The proof is randomised, so
///    KEEP `initCode` UNTIL THE WALLET IS DEPLOYED: signing again gives other bytes and
///    another address, and money sent to an address whose initCode is lost is lost.
///  - deployWithProof(salt, initCode, proof): initCode carries an empty proof (v == 0)
///    and the wallet asks this contract for `proof` while it is being created. The address
///    then depends on the keys only, so it can be computed again from a backup of the keys.
contract HybridDeployer {
    event Deployed(address indexed account, bytes32 indexed salt);

    bytes32 private constant PROOF_SLOT = keccak256("XDC-HybridDeployer.proof");

    function addressOf(bytes32 salt, bytes32 initCodeHash) public view returns (address) {
        return address(uint160(uint256(keccak256(
            abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)))));
    }

    /// Returns the existing wallet if it is already there, as ERC-4337 requires.
    function deploy(bytes32 salt, bytes calldata initCode) external returns (address account) {
        account = addressOf(salt, keccak256(initCode));
        if (account.code.length != 0) return account;
        _create(salt, initCode);
    }

    /// `proof` is abi.encode(HybridAccountV3.Sigs). It is kept in transient storage for the
    /// length of the creation only, and the wallet checks it like any other setup proof.
    function deployWithProof(bytes32 salt, bytes calldata initCode, bytes calldata proof)
        external returns (address account)
    {
        account = addressOf(salt, keccak256(initCode));
        if (account.code.length != 0) return account;
        bytes32 slot = PROOF_SLOT;
        assembly ("memory-safe") {
            if tload(slot) { revert(0, 0) } // no nesting
            tstore(slot, proof.length)
            for { let i := 0 } lt(i, proof.length) { i := add(i, 32) } {
                tstore(add(slot, add(1, shr(5, i))), calldataload(add(proof.offset, i)))
            }
        }
        _create(salt, initCode);
        assembly ("memory-safe") { tstore(slot, 0) }
    }

    /// The proof of the wallet being created now, empty at any other time.
    function setupProof() external view returns (bytes memory out) {
        bytes32 slot = PROOF_SLOT;
        assembly ("memory-safe") {
            let n := tload(slot)
            out := mload(0x40)
            mstore(out, n)
            for { let i := 0 } lt(i, n) { i := add(i, 32) } {
                mstore(add(add(out, 0x20), i), tload(add(slot, add(1, shr(5, i)))))
            }
            mstore(0x40, add(add(out, 0x20), and(add(n, 0x1f), not(0x1f))))
        }
    }

    function _create(bytes32 salt, bytes calldata initCode) private {
        bytes memory code = initCode;
        address made;
        assembly ("memory-safe") {
            made := create2(0, add(code, 0x20), mload(code), salt)
            if iszero(made) {
                let p := mload(0x40)
                returndatacopy(p, 0, returndatasize())
                revert(p, returndatasize())
            }
        }
        emit Deployed(made, salt);
    }
}
