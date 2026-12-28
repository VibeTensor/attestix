// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @title AnchorLog
/// @notice Emits one event per anchored root. No storage, no owner, no upgrade:
/// the sender is the attester, and verifiers decide which senders they trust.
/// Deploy once per chain (same CREATE2 address where supported).
contract AnchorLog {
    event Anchored(address indexed sender, bytes32 indexed root);

    function anchor(bytes32 root) external {
        emit Anchored(msg.sender, root);
    }
}
