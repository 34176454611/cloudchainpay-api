import asyncio
from copy import deepcopy

import pytest

from app.profiles.catalog import (
    _validate_frozen_asset_profile,
    _validate_frozen_chain_profile,
    load_catalog,
    profile_content_hash,
)
from app.services.verification import verify_payment_option


def test_candidate_chain_profiles_never_return_verified():
    chain = load_catalog()["eip155.ethereum-mainnet"]
    asset = load_catalog()["asset.usdt.ethereum"]
    option = {
        "option_id": "usdt-ethereum",
        "chain_ref": chain["chain_ref"],
        "chain_profile_ref": {
            "profile_id": chain["profile_id"],
            "profile_version": chain["profile_version"],
            "profile_hash": profile_content_hash(chain, "chain"),
        },
        "asset_ref": {
            "profile_id": asset["profile_id"],
            "profile_version": asset["profile_version"],
            "profile_hash": profile_content_hash(asset, "asset"),
            "standard": asset["asset_standard"],
            "identifier": asset["asset_identifier"],
            "decimals": asset["decimals"],
        },
        "recipient": "0x1111111111111111111111111111111111111111",
        "amount_base_units": "1000000",
    }
    result = asyncio.run(
        verify_payment_option(option, "0x" + "a" * 64, 0)
    )
    assert result["status"] == "INDETERMINATE"
    assert result["reason_code"] == "PROFILE_NOT_FROZEN"


def test_candidate_chain_profile_cannot_be_promoted_without_identity_evidence():
    profile = deepcopy(load_catalog()["eip155.ethereum-mainnet"])
    profile["status"] = "frozen"
    with pytest.raises(ValueError):
        _validate_frozen_chain_profile(profile)


def test_candidate_asset_profile_cannot_be_promoted_with_open_items():
    profile = deepcopy(load_catalog()["asset.usdt.ethereum"])
    profile["status"] = "frozen"
    with pytest.raises(ValueError):
        _validate_frozen_asset_profile(profile)
