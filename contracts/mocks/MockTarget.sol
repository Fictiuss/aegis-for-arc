// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract MockTarget {
    uint256 public storedValue;
    address public lastCaller;
    uint256 public lastNativeValue;

    event ValueStored(address indexed caller, uint256 value, uint256 nativeValue);

    function setValue(uint256 newValue) external payable returns (uint256) {
        storedValue = newValue;
        lastCaller = msg.sender;
        lastNativeValue = msg.value;
        emit ValueStored(msg.sender, newValue, msg.value);
        return newValue;
    }

    function alwaysReverts() external pure {
        revert("MOCK_REVERT");
    }
}
