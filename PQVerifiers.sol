// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// The one function HybridAccountV3 needs from a signature scheme. The existing
/// MLDSA65Adapter (pure Solidity) already has this shape and can be used as is.
interface IPQVerifier {
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig)
        external view returns (bool);
}

/// @title PrecompileVerifier
/// @notice Puts one native signature-verify precompile behind IPQVerifier, so the
///         wallet does not care which scheme, address or input order a chain uses.
///         Stateless and immutable: one deployment can serve every wallet.
contract PrecompileVerifier is IPQVerifier {
    enum Layout {
        PK_SIG_MSG, // XDC, Polygon Bor, xOne
        PK_MSG_SIG  // BNB Chain
    }

    string public scheme; // for humans, e.g. "ML-DSA-65"
    address public immutable precompile;
    uint256 public immutable pkLength;
    uint256 public immutable sigLength;
    Layout public immutable layout;

    constructor(string memory scheme_, address precompile_, uint256 pkLength_,
                uint256 sigLength_, Layout layout_) {
        require(precompile_ != address(0) && pkLength_ != 0 && sigLength_ != 0, "bad args");
        scheme = scheme_;
        precompile = precompile_;
        pkLength = pkLength_;
        sigLength = sigLength_;
        layout = layout_;
    }

    /// False for anything but an explicit "1" from the precompile. In particular an
    /// absent precompile (no returndata) is a rejection, not a pass. The exact length
    /// checks matter: the precompile splits its input by position only.
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig)
        external view returns (bool)
    {
        if (pk.length != pkLength || sig.length != sigLength) return false;
        (bool ok, bytes memory out) = precompile.staticcall(
            layout == Layout.PK_SIG_MSG
                ? abi.encodePacked(pk, sig, digest)
                : abi.encodePacked(pk, digest, sig)
        );
        return ok && out.length == 32 && uint256(bytes32(out)) == 1;
    }
}
