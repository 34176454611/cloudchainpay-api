import asyncio
from urllib.parse import urlsplit

import httpx

TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def _quantity(value: str) -> int:
    return int(value, 16)


def _address_bytes(value: str) -> bytes:
    normalized = value.lower()
    if not normalized.startswith("0x") or len(normalized) != 42:
        raise ValueError("invalid EVM address")
    return bytes.fromhex(normalized[2:])


def _observe_receipt(receipt: dict, asset: dict, recipient: str, amount: str,
                     event_index: int, finalized_block: dict) -> dict:
    if receipt.get("status") != "0x1":
        return {"status": "REJECTED", "reason_code": "TRANSACTION_EXECUTION_FAILED"}
    logs = receipt.get("logs")
    if not isinstance(logs, list) or event_index >= len(logs):
        return {"status": "REJECTED", "reason_code": "TRANSFER_EVENT_INDEX_NOT_FOUND"}
    log = logs[event_index]
    topics = log.get("topics") or []
    expected_contract = _address_bytes(asset["asset_identifier"])
    expected_recipient = _address_bytes(recipient)
    if log.get("address", "").lower() != "0x" + expected_contract.hex():
        return {"status": "REJECTED", "reason_code": "ASSET_CONTRACT_MISMATCH"}
    if len(topics) != 3 or topics[0].lower() != TRANSFER_TOPIC0:
        return {"status": "REJECTED", "reason_code": "TRANSFER_EVENT_LAYOUT_MISMATCH"}
    if topics[2].lower()[-40:] != expected_recipient.hex():
        return {"status": "REJECTED", "reason_code": "RECIPIENT_MISMATCH"}
    data = log.get("data", "")
    if not isinstance(data, str) or len(data) != 66:
        return {"status": "REJECTED", "reason_code": "TRANSFER_AMOUNT_ENCODING_INVALID"}
    if _quantity(data) != int(amount):
        return {"status": "REJECTED", "reason_code": "AMOUNT_MISMATCH"}
    block_number = _quantity(receipt["blockNumber"])
    finalized_number = _quantity(finalized_block["number"])
    if block_number > finalized_number:
        return {
            "status": "INDETERMINATE",
            "reason_code": "TRANSACTION_NOT_FINALIZED",
            "transaction_block": block_number,
            "finalized_block": finalized_number,
        }
    return {
        "status": "OBSERVED_MATCH",
        "transaction_hash": receipt.get("transactionHash"),
        "block_number": block_number,
        "block_hash": receipt.get("blockHash"),
        "event_index": event_index,
        "asset_contract": log.get("address"),
        "recipient": recipient,
        "amount_base_units": str(_quantity(data)),
        "finalized_block": finalized_number,
    }


async def _observe_one(url: str, chain: dict, asset: dict, recipient: str,
                       amount: str, transaction_id: str, event_index: int) -> dict:
    async with httpx.AsyncClient(timeout=10.0) as client:
        async def rpc(method: str, params: list):
            response = await client.post(
                url,
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            )
            response.raise_for_status()
            body = response.json()
            if "error" in body:
                raise ValueError(f"RPC {method} returned an error")
            return body.get("result")

        chain_id = await rpc("eth_chainId", [])
        genesis = await rpc("eth_getBlockByNumber", ["0x0", False])
        if _quantity(chain_id) != chain["network_identity"]["chain_id"]:
            raise ValueError("RPC endpoint chain ID mismatch")
        if genesis.get("hash", "").lower() != chain["network_identity"]["genesis_hash"].lower():
            raise ValueError("RPC endpoint genesis hash mismatch")
        receipt = await rpc("eth_getTransactionReceipt", [transaction_id])
        if receipt is None:
            return {"status": "INDETERMINATE", "reason_code": "TRANSACTION_NOT_FOUND"}
        containing = await rpc("eth_getBlockByNumber", [receipt["blockNumber"], False])
        finalized = await rpc("eth_getBlockByNumber", ["finalized", False])
        if containing is None or containing.get("hash") != receipt.get("blockHash"):
            return {"status": "INDETERMINATE", "reason_code": "BLOCK_RECEIPT_INCONSISTENCY"}
        result = _observe_receipt(receipt, asset, recipient, amount, event_index, finalized)
        result["source_host"] = urlsplit(url).hostname
        return result


async def observe_erc20_transfer(urls: list[str], chain: dict, asset: dict, recipient: str,
                                 amount: str, transaction_id: str, event_index: int) -> dict:
    unique_urls = list(dict.fromkeys(urls))
    if len(unique_urls) < 2:
        return {"status": "INDETERMINATE", "reason_code": "TWO_RPC_SOURCES_REQUIRED"}
    try:
        observations = await asyncio.gather(*[
            _observe_one(url, chain, asset, recipient, amount, transaction_id, event_index)
            for url in unique_urls[:2]
        ], return_exceptions=True)
    except Exception:
        return {"status": "INDETERMINATE", "reason_code": "RPC_OBSERVATION_FAILED"}
    if any(isinstance(item, Exception) for item in observations):
        return {"status": "INDETERMINATE", "reason_code": "RPC_SOURCE_ERROR"}
    first, second = observations
    comparable_first = {key: value for key, value in first.items() if key != "source_host"}
    comparable_second = {key: value for key, value in second.items() if key != "source_host"}
    if comparable_first != comparable_second:
        return {
            "status": "INDETERMINATE",
            "reason_code": "RPC_SOURCES_DISAGREE",
            "observations": observations,
        }
    return {
        "status": first["status"],
        "reason_code": first.get("reason_code"),
        "observations": observations,
        "source_independence": "UNASSESSED",
    }
