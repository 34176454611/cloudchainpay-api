import asyncio
import hashlib
import re
from urllib.parse import urlsplit

import httpx

TRANSFER_TOPIC0 = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def decode_base58check(value: str) -> bytes:
    number = 0
    for char in value:
        if char not in BASE58_ALPHABET:
            raise ValueError("invalid Base58 character")
        number = number * 58 + BASE58_ALPHABET.index(char)
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading = len(value) - len(value.lstrip("1"))
    decoded = b"\x00" * leading + raw
    if len(decoded) != 25:
        raise ValueError("invalid TRON Base58Check address length")
    payload, checksum = decoded[:-4], decoded[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected or payload[0] != 0x41:
        raise ValueError("invalid TRON Base58Check checksum or network prefix")
    return payload


def _canonical_hex_address(value: str) -> bytes:
    normalized = value[2:] if value.startswith("0x") else value
    raw = bytes.fromhex(normalized)
    if len(raw) == 20:
        raw = b"\x41" + raw
    if len(raw) != 21 or raw[0] != 0x41:
        raise ValueError("invalid TRON canonical address")
    return raw


async def _observe_one(base_url: str, chain: dict, asset: dict, recipient: str,
                       amount: str, transaction_id: str, event_index: int) -> dict:
    async with httpx.AsyncClient(timeout=12.0) as client:
        async def post(path: str, body: dict):
            response = await client.post(base_url.rstrip("/") + path, json=body)
            response.raise_for_status()
            return response.json()

        genesis = await post("/wallet/getblockbynum", {"num": 0})
        genesis_id = genesis.get("blockID", "").lower()
        if genesis_id != chain["network_identity"]["genesis_hash"].lower():
            raise ValueError("TRON RPC endpoint genesis hash mismatch")
        info = await post("/walletsolidity/gettransactioninfobyid", {"value": transaction_id})
        if not info or not info.get("id"):
            return {"status": "INDETERMINATE", "reason_code": "SOLIDIFIED_TRANSACTION_NOT_FOUND"}
        if info.get("id", "").lower() != transaction_id.lower():
            return {"status": "INDETERMINATE", "reason_code": "TRANSACTION_HASH_MISMATCH"}
        if info.get("result") == "FAILED" or info.get("receipt", {}).get("result") != "SUCCESS":
            return {"status": "REJECTED", "reason_code": "TRANSACTION_EXECUTION_FAILED"}
        logs = info.get("log") or []
        if event_index >= len(logs):
            return {"status": "REJECTED", "reason_code": "TRANSFER_EVENT_INDEX_NOT_FOUND"}
        log = logs[event_index]
        topics = [item.lower().removeprefix("0x") for item in log.get("topics", [])]
        expected_contract = decode_base58check(asset["asset_identifier"])
        expected_recipient = (
            decode_base58check(recipient)
            if not re.fullmatch(r"(?:0x)?[0-9a-fA-F]{40,42}", recipient)
            else _canonical_hex_address(recipient)
        )
        contract_hex = log.get("address", "").lower().removeprefix("0x")
        if contract_hex != expected_contract.hex():
            return {"status": "REJECTED", "reason_code": "ASSET_CONTRACT_MISMATCH"}
        if len(topics) != 3 or topics[0] != TRANSFER_TOPIC0:
            return {"status": "REJECTED", "reason_code": "TRANSFER_EVENT_LAYOUT_MISMATCH"}
        if topics[2][-40:] != expected_recipient[1:].hex():
            return {"status": "REJECTED", "reason_code": "RECIPIENT_MISMATCH"}
        data = log.get("data", "").lower().removeprefix("0x")
        if len(data) != 64 or int(data, 16) != int(amount):
            return {"status": "REJECTED", "reason_code": "AMOUNT_MISMATCH"}
        return {
            "status": "OBSERVED_MATCH",
            "transaction_id": info.get("id"),
            "block_number": info.get("blockNumber"),
            "event_index": event_index,
            "asset_contract": asset["asset_identifier"],
            "recipient": recipient,
            "amount_base_units": str(int(data, 16)),
            "source_host": urlsplit(base_url).hostname,
            "finality_evidence": "SOLIDITY_NODE_RECEIPT",
        }


async def observe_trc20_transfer(urls: list[str], chain: dict, asset: dict, recipient: str,
                                 amount: str, transaction_id: str, event_index: int) -> dict:
    unique_urls = list(dict.fromkeys(urls))
    if len(unique_urls) < 2:
        return {"status": "INDETERMINATE", "reason_code": "TWO_RPC_SOURCES_REQUIRED"}
    observations = await asyncio.gather(*[
        _observe_one(url, chain, asset, recipient, amount, transaction_id, event_index)
        for url in unique_urls[:2]
    ], return_exceptions=True)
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
