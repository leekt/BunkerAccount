// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Zero-allocation, EIP-2-compliant secp256k1 ECDSA recovery directly from calldata.
library ECDSALib {
    /// @dev secp256k1 half curve order `n / 2` for EIP-2 signature malleability rejection.
    uint256 internal constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @dev Recovers the signer from a raw 65-byte `(r || s || v)` calldata signature using scratch space.
    /// Returns `address(0)` on malformed length, invalid `v`, malleable `s > SECP256K1_HALF_N`, or precompile failure.
    function recoverCalldata(bytes32 hash, bytes calldata sig) internal view returns (address recovered) {
        if (sig.length != 65) return address(0);
        assembly ("memory-safe") {
            let off := sig.offset
            let r := calldataload(off)
            let s := calldataload(add(off, 0x20))
            let v := byte(0, calldataload(add(off, 0x40)))
            if and(iszero(gt(s, SECP256K1_HALF_N)), or(eq(v, 27), eq(v, 28))) {
                let ptr := mload(0x40)
                mstore(0x00, hash)
                mstore(0x20, v)
                mstore(0x40, r)
                mstore(0x60, s)
                // Scratch slots 0x00..0x7f: restore 0x40 and zero 0x60 after precompile call.
                let ok := staticcall(gas(), 1, 0x00, 0x80, 0x00, 0x20)
                if and(ok, iszero(lt(returndatasize(), 0x20))) {
                    recovered := mload(0x00)
                }
                mstore(0x40, ptr)
                mstore(0x60, 0)
            }
        }
    }
}
