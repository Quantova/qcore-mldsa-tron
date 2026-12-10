// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Verify an ML-DSA-44 signature on TRON through the TIP-899 precompile at
// 0x02000018. The input is the message, then the 2420 byte signature, then the
// 1312 byte public key, laid end to end. ML-DSA-44 is fixed length, so there is
// no padding. The precompile returns a 32 byte word, one for valid.
//
// Author Paul O'Neil, founder of Quantova.
contract VerifyMLDSA {
    address constant VERIFY_ML_DSA_44 = address(0x02000018);

    function verify(bytes32 message, bytes calldata signature, bytes calldata publicKey)
        external
        view
        returns (bool ok)
    {
        require(signature.length == 2420, "bad signature length");
        require(publicKey.length == 1312, "bad public key length");
        bytes memory input = abi.encodePacked(message, signature, publicKey);
        (bool success, bytes memory out) = VERIFY_ML_DSA_44.staticcall(input);
        ok = success && out.length == 32 && uint256(bytes32(out)) == 1;
    }
}
