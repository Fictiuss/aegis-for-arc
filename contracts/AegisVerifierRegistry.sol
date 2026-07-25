// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";

import {IAegisVerifierRegistry} from "./interfaces/IAegisVerifierRegistry.sol";

/// @title AegisVerifierRegistry
/// @notice Maintains the independent verifier set and quorum used by Aegis guards.
contract AegisVerifierRegistry is IAegisVerifierRegistry, Ownable2Step {
    error InvalidThreshold(uint256 requested, uint256 verifierCount);
    error InvalidVerifier(address verifier);
    error TooManyVerifiers(uint256 supplied, uint256 maximum);
    error VerifierAlreadyInState(address verifier, bool enabled);
    error RemovalBreaksQuorum(uint256 remaining, uint256 threshold);

    event VerifierStatusChanged(address indexed verifier, bool enabled);
    event ThresholdChanged(uint16 previousThreshold, uint16 newThreshold);

    mapping(address verifier => bool enabled) public override isVerifier;

    uint16 public verifierCount;
    uint16 public override threshold;

    constructor(
        address initialOwner,
        address[] memory initialVerifiers,
        uint16 initialThreshold
    ) Ownable(initialOwner) {
        uint256 length = initialVerifiers.length;
        if (length > type(uint16).max) {
            revert TooManyVerifiers(length, type(uint16).max);
        }

        for (uint256 i; i < length; ++i) {
            address verifier = initialVerifiers[i];
            if (verifier == address(0)) revert InvalidVerifier(verifier);
            if (isVerifier[verifier]) revert VerifierAlreadyInState(verifier, true);

            isVerifier[verifier] = true;
            emit VerifierStatusChanged(verifier, true);
        }

        verifierCount = uint16(length);
        _setThreshold(initialThreshold);
    }

    /// @notice Adds or removes a verifier.
    /// @dev Removal is rejected if it would make the active quorum impossible.
    function setVerifier(address verifier, bool enabled) external onlyOwner {
        if (verifier == address(0)) revert InvalidVerifier(verifier);
        if (isVerifier[verifier] == enabled) {
            revert VerifierAlreadyInState(verifier, enabled);
        }

        if (enabled) {
            isVerifier[verifier] = true;
            ++verifierCount;
        } else {
            uint16 remaining = verifierCount - 1;
            if (remaining < threshold) revert RemovalBreaksQuorum(remaining, threshold);

            isVerifier[verifier] = false;
            verifierCount = remaining;
        }

        emit VerifierStatusChanged(verifier, enabled);
    }

    /// @notice Updates the signature quorum.
    function setThreshold(uint16 newThreshold) external onlyOwner {
        _setThreshold(newThreshold);
    }

    function _setThreshold(uint16 newThreshold) internal {
        if (newThreshold == 0 || newThreshold > verifierCount) {
            revert InvalidThreshold(newThreshold, verifierCount);
        }

        uint16 previous = threshold;
        threshold = newThreshold;
        emit ThresholdChanged(previous, newThreshold);
    }
}
