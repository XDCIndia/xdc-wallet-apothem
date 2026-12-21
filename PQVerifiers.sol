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
        PK_SIG_MSG, // XDC, Polygon Bor, xOne fixed-scheme precompiles (0x0113, 0x0115, ...)
        PK_MSG_SIG, // BNB Chain
        // xOne generic PQ_VERIFY at 0x0101 (XDPoS PQ v0.5): the canonical Solidity ABI
        // encoding of (uint256 schemeId, bytes pk, bytes msg, bytes sig). The precompile
        // answers a 32-byte 1 or 0; an unknown scheme id answers 0.
        ABI_SCHEME_PK_MSG_SIG
    }

    string public scheme; // for humans, e.g. "ML-DSA-65"
    address public immutable precompile;
    uint256 public immutable pkLength;
    uint256 public immutable sigLength;
    Layout public immutable layout;
    /// Scheme id for ABI_SCHEME_PK_MSG_SIG (for example 2 = ML-DSA-65 on xOne), else 0.
    uint16 public immutable schemeId;

    constructor(string memory scheme_, address precompile_, uint256 pkLength_,
                uint256 sigLength_, Layout layout_, uint16 schemeId_) {
        require(precompile_ != address(0) && pkLength_ != 0 && sigLength_ != 0, "bad args");
        // A scheme id belongs to the generic layout only, and that layout needs one.
        require((layout_ == Layout.ABI_SCHEME_PK_MSG_SIG) == (schemeId_ != 0), "bad scheme id");
        scheme = scheme_;
        precompile = precompile_;
        pkLength = pkLength_;
        sigLength = sigLength_;
        layout = layout_;
        schemeId = schemeId_;
    }

    /// False for anything but an explicit "1" from the precompile. In particular an
    /// absent precompile (no returndata) is a rejection, not a pass. The exact length
    /// checks matter: the fixed-scheme precompiles split their input by position only.
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig)
        external view returns (bool)
    {
        if (pk.length != pkLength || sig.length != sigLength) return false;
        bytes memory input;
        if (layout == Layout.PK_SIG_MSG) input = abi.encodePacked(pk, sig, digest);
        else if (layout == Layout.PK_MSG_SIG) input = abi.encodePacked(pk, digest, sig);
        else input = abi.encode(uint256(schemeId), pk, abi.encodePacked(digest), sig);
        (bool ok, bytes memory out) = precompile.staticcall(input);
        return ok && out.length == 32 && uint256(bytes32(out)) == 1;
    }
}
