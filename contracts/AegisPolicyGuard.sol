// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

import {IAegisVerifierRegistry} from "./interfaces/IAegisVerifierRegistry.sol";

/// @title AegisPolicyGuard
/// @notice Executes only calls that satisfy a policy-bound verifier quorum.
/// @dev Verifier signatures must be sorted by recovered signer address in ascending order.
contract AegisPolicyGuard is EIP712, Ownable2Step, Pausable, ReentrancyGuard {
    struct ExecutionAttestation {
        address account;
        address target;
        uint256 value;
        bytes32 dataHash;
        bytes32 policyHash;
        uint256 nonce;
        uint48 validAfter;
        uint48 validUntil;
    }

    bytes32 public constant EXECUTION_ATTESTATION_TYPEHASH = keccak256(
        "ExecutionAttestation(address account,address target,uint256 value,bytes32 dataHash,bytes32 policyHash,uint256 nonce,uint48 validAfter,uint48 validUntil)"
    );

    error UnauthorizedController(address caller);
    error InvalidAddress();
    error InvalidAccount(address expected, address received);
    error InvalidPolicy(bytes32 expected, bytes32 received);
    error CalldataHashMismatch(bytes32 expected, bytes32 received);
    error InvalidValidityWindow(uint48 validAfter, uint48 validUntil);
    error AttestationNotYetValid(uint48 validAfter, uint48 currentTime);
    error AttestationExpired(uint48 validUntil, uint48 currentTime);
    error AttestationLifetimeExceeded(uint48 requested, uint48 maximum);
    error NonceAlreadyUsed(uint256 nonce);
    error QuorumNotMet(uint256 supplied, uint256 required);
    error UnauthorizedVerifier(address signer);
    error SignaturesNotStrictlySorted(address previous, address current);
    error TargetCallFailed(bytes returnData);

    event ExecutionApproved(
        bytes32 indexed digest,
        uint256 indexed nonce,
        address indexed target,
        uint256 value,
        bytes32 dataHash,
        bytes32 policyHash,
        uint256 verifierCount
    );
    event ControllerChanged(address indexed previousController, address indexed newController);
    event RegistryChanged(address indexed previousRegistry, address indexed newRegistry);
    event PolicyHashChanged(bytes32 indexed previousPolicyHash, bytes32 indexed newPolicyHash);
    event MaximumLifetimeChanged(uint48 previousLifetime, uint48 newLifetime);

    IAegisVerifierRegistry public verifierRegistry;
    address public controller;
    bytes32 public activePolicyHash;
    uint48 public maxAttestationLifetime;

    mapping(uint256 nonce => bool used) public usedNonces;

    modifier onlyController() {
        if (msg.sender != controller) revert UnauthorizedController(msg.sender);
        _;
    }

    constructor(
        address initialOwner,
        address initialController,
        IAegisVerifierRegistry initialRegistry,
        bytes32 initialPolicyHash,
        uint48 initialMaxAttestationLifetime
    ) EIP712("AegisPolicyGuard", "1") Ownable(initialOwner) {
        if (
            initialOwner == address(0) ||
            initialController == address(0) ||
            address(initialRegistry) == address(0) ||
            initialPolicyHash == bytes32(0) ||
            initialMaxAttestationLifetime == 0
        ) revert InvalidAddress();

        controller = initialController;
        verifierRegistry = initialRegistry;
        activePolicyHash = initialPolicyHash;
        maxAttestationLifetime = initialMaxAttestationLifetime;
    }

    receive() external payable {}

    /// @notice Executes an exact call after validating the attached verifier quorum.
    /// @return returnData Raw data returned by the target.
    function execute(
        ExecutionAttestation calldata attestation,
        bytes calldata callData,
        bytes[] calldata signatures
    ) external onlyController whenNotPaused nonReentrant returns (bytes memory returnData) {
        _validateIntent(attestation, callData);

        bytes32 digest = _hashTypedDataV4(_hashAttestation(attestation));
        uint256 signerCount = _validateSignatures(digest, signatures);

        usedNonces[attestation.nonce] = true;

        bool success;
        (success, returnData) = attestation.target.call{value: attestation.value}(callData);
        if (!success) revert TargetCallFailed(returnData);

        emit ExecutionApproved(
            digest,
            attestation.nonce,
            attestation.target,
            attestation.value,
            attestation.dataHash,
            attestation.policyHash,
            signerCount
        );
    }

    /// @notice Returns the EIP-712 digest verifiers must sign.
    function hashAttestation(
        ExecutionAttestation calldata attestation
    ) external view returns (bytes32) {
        return _hashTypedDataV4(_hashAttestation(attestation));
    }

    function setController(address newController) external onlyOwner {
        if (newController == address(0)) revert InvalidAddress();
        address previous = controller;
        controller = newController;
        emit ControllerChanged(previous, newController);
    }

    function setVerifierRegistry(IAegisVerifierRegistry newRegistry) external onlyOwner {
        if (address(newRegistry) == address(0)) revert InvalidAddress();
        address previous = address(verifierRegistry);
        verifierRegistry = newRegistry;
        emit RegistryChanged(previous, address(newRegistry));
    }

    function setActivePolicyHash(bytes32 newPolicyHash) external onlyOwner {
        if (newPolicyHash == bytes32(0)) revert InvalidPolicy(activePolicyHash, newPolicyHash);
        bytes32 previous = activePolicyHash;
        activePolicyHash = newPolicyHash;
        emit PolicyHashChanged(previous, newPolicyHash);
    }

    function setMaxAttestationLifetime(uint48 newLifetime) external onlyOwner {
        if (newLifetime == 0) revert InvalidValidityWindow(0, 0);
        uint48 previous = maxAttestationLifetime;
        maxAttestationLifetime = newLifetime;
        emit MaximumLifetimeChanged(previous, newLifetime);
    }

    function pause() external onlyOwner {
        _pause();
    }

    function unpause() external onlyOwner {
        _unpause();
    }

    function _validateIntent(
        ExecutionAttestation calldata attestation,
        bytes calldata callData
    ) internal view {
        if (attestation.account != address(this)) {
            revert InvalidAccount(address(this), attestation.account);
        }
        if (attestation.target == address(0)) revert InvalidAddress();
        if (attestation.policyHash != activePolicyHash) {
            revert InvalidPolicy(activePolicyHash, attestation.policyHash);
        }

        bytes32 receivedDataHash = keccak256(callData);
        if (attestation.dataHash != receivedDataHash) {
            revert CalldataHashMismatch(attestation.dataHash, receivedDataHash);
        }
        if (usedNonces[attestation.nonce]) revert NonceAlreadyUsed(attestation.nonce);
        if (attestation.validUntil < attestation.validAfter) {
            revert InvalidValidityWindow(attestation.validAfter, attestation.validUntil);
        }

        uint48 currentTime = uint48(block.timestamp);
        if (currentTime < attestation.validAfter) {
            revert AttestationNotYetValid(attestation.validAfter, currentTime);
        }
        if (currentTime > attestation.validUntil) {
            revert AttestationExpired(attestation.validUntil, currentTime);
        }

        uint48 lifetime = attestation.validUntil - attestation.validAfter;
        if (lifetime > maxAttestationLifetime) {
            revert AttestationLifetimeExceeded(lifetime, maxAttestationLifetime);
        }
    }

    function _validateSignatures(
        bytes32 digest,
        bytes[] calldata signatures
    ) internal view returns (uint256 signerCount) {
        uint256 required = verifierRegistry.threshold();
        uint256 supplied = signatures.length;
        if (supplied < required) revert QuorumNotMet(supplied, required);

        address previousSigner;
        for (uint256 i; i < supplied; ++i) {
            address signer = ECDSA.recover(digest, signatures[i]);
            if (uint160(signer) <= uint160(previousSigner)) {
                revert SignaturesNotStrictlySorted(previousSigner, signer);
            }
            if (!verifierRegistry.isVerifier(signer)) {
                revert UnauthorizedVerifier(signer);
            }

            previousSigner = signer;
        }

        return supplied;
    }

    function _hashAttestation(
        ExecutionAttestation calldata attestation
    ) internal pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    EXECUTION_ATTESTATION_TYPEHASH,
                    attestation.account,
                    attestation.target,
                    attestation.value,
                    attestation.dataHash,
                    attestation.policyHash,
                    attestation.nonce,
                    attestation.validAfter,
                    attestation.validUntil
                )
            );
    }
}
