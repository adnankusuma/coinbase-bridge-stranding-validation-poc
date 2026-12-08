// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

type Pubkey is bytes32;

enum MessageType { Call, Transfer, TransferAndCall }

struct IncomingMessage {
    Pubkey outgoingMessagePubkey;
    uint64 nonce;
    Pubkey sender;
    uint64 gasLimit;
    MessageType ty;
    bytes data;
}

struct Transfer {
    address localToken;
    Pubkey remoteToken;
    bytes32 to;
    uint64 remoteAmount;
}

struct Call {
    uint8 ty;
    address to;
    uint128 value;
    bytes data;
}

struct Ix {
    Pubkey programId;
    bytes[] serializedAccounts;
    bytes data;
}

interface IBridge {
    function relayMessages(IncomingMessage[] calldata messages) external;
    function bridgeToken(Transfer memory transfer, Ix[] calldata ixs) external payable;
    function getMessageHash(IncomingMessage calldata message) external pure returns (bytes32);
    function successes(bytes32) external view returns (bool);
    function failures(bytes32) external view returns (bool);
    function deposits(address localToken, Pubkey remoteToken) external view returns (uint256);
    function scalars(address localToken, Pubkey remoteToken) external view returns (uint256);
    function paused() external view returns (bool);
    function getNextNonce() external view returns (uint64);
    function REMOTE_BRIDGE() external view returns (Pubkey);
}

interface IBridgeValidator {
    struct SignedMessage { bytes32 innerMessageHash; Pubkey outgoingMessagePubkey; }
    function registerMessages(SignedMessage[] calldata signedMessages, bytes calldata validatorSigs) external;
    function validMessages(bytes32) external view returns (bool);
    function nextNonce() external view returns (uint256);
    function getBaseThreshold() external view returns (uint128);
    function getBaseValidatorCount() external view returns (uint256);
    function isBaseValidator(address) external view returns (bool);
    function partnerValidatorThreshold() external view returns (uint256);
}

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function approve(address,uint256) external returns (bool);
    function transfer(address,uint256) external returns (bool);
    function totalSupply() external view returns (uint256);
    function decimals() external view returns (uint8);
}
