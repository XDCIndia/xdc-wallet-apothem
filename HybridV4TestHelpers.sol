// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// TEST ONLY. The part of a Safe that a module touches: enabled modules may make the Safe
/// CALL (operation 0) or DELEGATECALL (1); `admin` stands for the Safe owners' threshold.
contract MockSafe {
    address public immutable admin;
    mapping(address => bool) public modules;

    constructor() { admin = msg.sender; }

    receive() external payable {}

    function enableModule(address m) external { require(msg.sender == admin, "admin"); modules[m] = true; }

    function adminCall(address to, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == admin, "admin");
        (bool ok, bytes memory out) = to.call(data);
        if (!ok) assembly { revert(add(out, 32), mload(out)) }
        return out;
    }

    function execTransactionFromModule(address to, uint256 value, bytes calldata data, uint8 operation)
        external returns (bool success)
    {
        require(modules[msg.sender], "not a module");
        if (operation == 1) (success,) = to.delegatecall(data);
        else (success,) = to.call{value: value}(data);
    }
}

/// TEST ONLY. A token whose transfer a cap cannot see from the call value.
contract TestToken {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 n) external { balanceOf[to] += n; }
    function transfer(address to, uint256 n) external returns (bool) {
        balanceOf[msg.sender] -= n;
        balanceOf[to] += n;
        return true;
    }
}
