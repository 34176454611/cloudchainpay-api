import json
import re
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
    status = document.get("status")
    if status not in {"candidate", "frozen"}:
        raise ValueError(f"{kind} profile status is not eligible for v0.1 use")
    return document


def _validate_frozen_chain_profile(profile: dict) -> None:
    identity = profile.get("network_identity")
    if not isinstance(identity, dict) or identity.get("identity_verification") != "verified":
        raise ValueError("Chain Profile network identity is not independently verified")
    genesis_hash = identity.get("genesis_hash")
    if not isinstance(genesis_hash, str) or re.fullmatch(r"(?:0x)?[0-9a-fA-F]{64}", genesis_hash) is None:
        raise ValueError("Chain Profile genesis hash is missing or malformed")
    observations = identity.get("genesis_hash_observations")
    if not isinstance(observations, list) or len(observations) < 2:
        raise ValueError("Chain Profile requires two genesis-hash observation sources")
    source_urls = set()
    normalized_genesis = genesis_hash.removeprefix("0x").lower()
    for observation in observations:
        if not isinstance(observation, dict):
            raise ValueError("genesis-hash observation must be an object")
        observed_hash = observation.get("observed_hash")
        if not isinstance(observed_hash, str) or observed_hash.removeprefix("0x").lower() != normalized_genesis:
            raise ValueError("genesis-hash observation does not match pinned hash")
        source_url = observation.get("source_url")
        source_name = observation.get("source")
        if not isinstance(source_url, str) or not source_url or source_url in source_urls:
            raise ValueError("genesis-hash observation sources must have distinct URLs")
        if not isinstance(source_name, str) or not source_name:
            raise ValueError("genesis-hash observation source name is missing")
        source_urls.add(source_url)
    required_sections = {
        "transaction_format": ("display_encoding", "raw_length_bytes", "prefix", "execution_status_source"),
        "address_format": ("display_encoding", "canonical_form", "checksum_rule", "raw_length_bytes"),
        "event_model": ("model", "canonical_collection", "event_index_semantics", "failed_execution_event_handling"),
    }
    for section, fields in required_sections.items():
        values = profile.get(section)
        if not isinstance(values, dict) or any(values.get(field) is None for field in fields):
            raise ValueError(f"Chain Profile {section} is incomplete")
    finality = profile.get("finality_profile")
    if not isinstance(finality, dict) or finality.get("status") != "reviewed":
        raise ValueError("Chain Profile finality profile has not been reviewed")
    if any(not isinstance(finality.get(field), str) or not finality.get(field)
           for field in ("mechanism", "acceptance_rule", "reorg_handling")):
        raise ValueError("Chain Profile finality rules are incomplete")
    evidence = profile.get("evidence_requirements")
    if not isinstance(evidence, dict):
        raise ValueError("Chain Profile evidence requirements are missing")
    if evidence.get("minimum_evidence_level") not in {"E1", "E2", "E3"}:
        raise ValueError("Chain Profile evidence assurance threshold is unresolved")
    if evidence.get("minimum_source_independence_level") not in {"S0", "S1", "S2", "S3"}:
        raise ValueError("Chain Profile source-independence threshold is unresolved")
    operator_count = evidence.get("minimum_distinct_verified_operator_count")
    if isinstance(operator_count, bool) or not isinstance(operator_count, int) or operator_count < 1:
        raise ValueError("Chain Profile verified-operator threshold is unresolved")
    if profile.get("open_items") != []:
        raise ValueError("frozen Chain Profile must have no open items")


def _validate_frozen_asset_profile(profile: dict) -> None:
    if profile.get("open_items") != []:
        raise ValueError("frozen Asset Profile must have no open items")
    if profile.get("asset_standard") not in {"erc20", "trc20"}:
        raise ValueError("frozen Asset Profile must be a reviewed ERC-20 or TRC-20 token")
    transfer_event = profile.get("transfer_event")
    if not isinstance(transfer_event, dict) or not isinstance(transfer_event.get("signature"), str):
        raise ValueError("frozen Asset Profile must define an exact transfer event signature")
    semantics = profile.get("transfer_semantics")
    if not isinstance(semantics, dict):
        raise ValueError("Asset Profile transfer semantics are missing")
    if semantics.get("fee_on_transfer") == "unresolved" or semantics.get("rebasing") == "unresolved":
        raise ValueError("Asset Profile transfer semantics are unresolved")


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
    if chain["status"] == "frozen":
        _validate_frozen_chain_profile(chain)
    if asset["status"] == "frozen":
        _validate_frozen_asset_profile(asset)
    return chain, asset
