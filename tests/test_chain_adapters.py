import pytest

from app.chains.evm import TRANSFER_TOPIC0, _observe_receipt
from app.chains.tron import decode_base58check


def test_evm_transfer_event_decoder_matches_exact_contract_recipient_and_amount():
    contract = "0xdac17f958d2ee523a2206206994597c13d831ec7"
    recipient = "0x1111111111111111111111111111111111111111"
    amount = 2500000
    receipt = {
        "status": "0x1",
        "transactionHash": "0x" + "a" * 64,
        "blockNumber": "0x10",
        "blockHash": "0x" + "b" * 64,
        "logs": [{
            "address": contract,
            "topics": [
                TRANSFER_TOPIC0,
                "0x" + "0" * 24 + "2" * 40,
                "0x" + "0" * 24 + recipient[2:],
            ],
            "data": "0x" + format(amount, "064x"),
        }],
    }
    result = _observe_receipt(
        receipt,
        {"asset_identifier": contract},
        recipient,
        str(amount),
        0,
        {"number": "0x20"},
    )
    assert result["status"] == "OBSERVED_MATCH"
    assert result["amount_base_units"] == str(amount)


def test_evm_transfer_decoder_rejects_recipient_mismatch():
    contract = "0xdac17f958d2ee523a2206206994597c13d831ec7"
    receipt = {
        "status": "0x1",
        "blockNumber": "0x10",
        "blockHash": "0x" + "b" * 64,
        "logs": [{
            "address": contract,
            "topics": [
                TRANSFER_TOPIC0,
                "0x" + "0" * 64,
                "0x" + "0" * 24 + "2" * 40,
            ],
            "data": "0x" + format(100, "064x"),
        }],
    }
    result = _observe_receipt(
        receipt, {"asset_identifier": contract},
        "0x1111111111111111111111111111111111111111", "100", 0, {"number": "0x20"}
    )
    assert result["status"] == "REJECTED"
    assert result["reason_code"] == "RECIPIENT_MISMATCH"


def test_tron_base58check_decodes_to_21_byte_mainnet_address():
    address = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
    decoded = decode_base58check(address)
    assert len(decoded) == 21
    assert decoded[0] == 0x41


def test_tron_base58check_rejects_bad_checksum():
    with pytest.raises(ValueError):
        decode_base58check("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u")
