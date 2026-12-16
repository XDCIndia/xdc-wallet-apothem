// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// Returns a very large blob, to grief whoever copies returndata.
contract Boomer {
    uint256 public hits;
    fallback() external payable {
        hits++;
        uint256 n = 100_000;
        assembly {
            return(0, n)
        }
    }
    receive() external payable {}
}

/// Always reverts.
contract Reverter {
    fallback() external payable { revert("nope"); }
    receive() external payable { revert("nope"); }
}

/// Accepts anything.
contract Sink {
    uint256 public hits;
    fallback() external payable { hits++; }
    receive() external payable { hits++; }
}

/// Calls back into the account while being paid.
contract Reenterer {
    address public account;
    bytes public payload;
    bool public tried;
    bool public succeeded;

    function arm(address a, bytes calldata p) external {
        account = a;
        payload = p;
    }

    receive() external payable {
        if (!tried) {
            tried = true;
            (bool ok, ) = account.call(payload);
            succeeded = ok;
        }
    }
}
