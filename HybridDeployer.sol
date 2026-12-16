// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title HybridDeployer
/// @notice Deploys a wallet at an address that is known beforehand, so it can be
///         funded first, or deployed by an ERC-4337 EntryPoint on its first use.
///
/// The address depends on the salt and on every byte of `initCode`, which holds the
/// owner, signers, delay, EntryPoint and setup proof. Anyone may deploy, but only
/// that exact wallet can ever appear there.
///
/// KEEP `initCode` UNTIL THE WALLET IS DEPLOYED. The setup proof in it is randomised,
/// so signing again gives different bytes and a different address. Money sent to an
/// address whose initCode is lost cannot be reached, even with every key.
contract HybridDeployer {
    event Deployed(address indexed account, bytes32 indexed salt);

    function addressOf(bytes32 salt, bytes32 initCodeHash) public view returns (address) {
        return address(uint160(uint256(keccak256(
            abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)))));
    }

    /// Returns the existing wallet if it is already there, as ERC-4337 requires.
    function deploy(bytes32 salt, bytes calldata initCode) external returns (address account) {
        account = addressOf(salt, keccak256(initCode));
        if (account.code.length != 0) return account;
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
