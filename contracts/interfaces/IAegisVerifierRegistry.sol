// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IAegisVerifierRegistry
/// @notice Read-only interface consumed by AegisPolicyGuard.
interface IAegisVerifierRegistry {
    function isVerifier(address account) external view returns (bool);

    function threshold() external view returns (uint16);
}
