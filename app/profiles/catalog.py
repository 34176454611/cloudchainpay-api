import json
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

import rfc8785

DATA_DIR = Path(__file__).parent / "data"
CHAIN_HASH_DOMAIN = b"CCP-CHAIN-PROFILE-CONTENT-HASH-V1\x00"
ASSET_HASH_DOMAIN = b"CCP-ASSET-PROFILE-CONTENT-HASH-V1\x00"


@lru_cache
def load_catalog() -> dict[str, dict]:
    catalog = {}
    for path in DATA_DIR.glob("*.json"):
        document = json.loads(path.read_text(encoding="utf-8"))
        catalog[document["profile_id"]] = document
    return catalog


def profile_content_hash(document: dict, kind: str) -> str:
    if kind == "chain":
        domain = CHAIN_HASH_DOMAIN
    elif kind == "asset":
        domain = ASSET_HASH_DOMAIN
    else:
        raise ValueError("profile kind must be chain or asset")
    return sha256(domain + rfc8785.dumps(document)).hexdigest()


def resolve_profile(profile_id: str, version: str, content_hash: str, kind: str) -> dict:
    document = load_catalog().get(profile_id)
    if document is None:
        raise ValueError(f"unknown {kind} profile")
    if document.get("profile_version") != version:
        raise ValueError(f"{kind} profile version mismatch")
    if profile_content_hash(document, kind) != content_hash:
        raise ValueError(f"{kind} profile content hash mismatch")
    return document


def validate_payment_option_profiles(option: dict) -> tuple[dict, dict]:
    chain_ref = option["chain_ref"]
    chain_ref_data = option["chain_profile_ref"]
    asset_ref_data = option["asset_ref"]
    chain = resolve_profile(
        chain_ref_data["profile_id"],
        chain_ref_data["profile_version"],
        chain_ref_data["profile_hash"],
        "chain",
    )
    asset = resolve_profile(
        asset_ref_data["profile_id"],
        asset_ref_data["profile_version"],
        asset_ref_data["profile_hash"],
        "asset",
    )
    if chain.get("chain_ref") != chain_ref or asset.get("chain_ref") != chain_ref:
        raise ValueError("ChainRef does not match the signed Chain and Asset Profiles")
    if asset.get("asset_standard") != asset_ref_data["standard"]:
        raise ValueError("Asset standard does not match the referenced Asset Profile")
    if asset.get("asset_identifier") != asset_ref_data["identifier"]:
        raise ValueError("Asset identifier does not match the referenced Asset Profile")
    if asset.get("decimals") != asset_ref_data["decimals"]:
        raise ValueError("Asset decimals do not match the referenced Asset Profile")
    return chain, asset
