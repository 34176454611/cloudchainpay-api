from app.core.config import get_settings
from app.profiles.catalog import validate_payment_option_profiles
from app.chains.evm import observe_erc20_transfer
from app.chains.tron import observe_trc20_transfer


async def verify_payment_option(option: dict, transaction_id: str, event_index: int) -> dict:
    try:
        chain, asset = validate_payment_option_profiles(option)
    except ValueError as exc:
        return {"status": "REJECTED", "reason_code": "PROFILE_REFERENCE_INVALID", "message": str(exc)}

    if chain.get("status") != "frozen" or asset.get("status") != "frozen":
        return {
            "status": "INDETERMINATE",
            "reason_code": "PROFILE_NOT_FROZEN",
            "chain_profile_status": chain.get("status"),
            "asset_profile_status": asset.get("status"),
            "message": "Candidate or draft profiles are not eligible for production payment verification.",
        }

    settings = get_settings()
    if option["chain_ref"] == "eip155:1" and asset["asset_standard"] == "erc20":
        urls = [item.strip() for item in settings.ethereum_rpc_urls.split(",") if item.strip()]
        observation = await observe_erc20_transfer(
            urls, chain, asset, option["recipient"], option["amount_base_units"],
            transaction_id, event_index,
        )
    elif option["chain_ref"] == "tron:728126428" and asset["asset_standard"] == "trc20":
        urls = [item.strip() for item in settings.tron_rpc_urls.split(",") if item.strip()]
        tron_transaction_id = transaction_id[2:] if transaction_id.startswith("0x") else transaction_id
        observation = await observe_trc20_transfer(
            urls, chain, asset, option["recipient"], option["amount_base_units"],
            tron_transaction_id, event_index,
        )
    else:
        return {"status": "INDETERMINATE", "reason_code": "UNSUPPORTED_CHAIN_ASSET_COMBINATION"}

    if observation.get("status") in {"OBSERVED_MATCH", "REJECTED"}:
        return {
            "status": "INDETERMINATE",
            "reason_code": "SOURCE_INDEPENDENCE_POLICY_UNDEFINED",
            "chain_observation": observation,
            "message": "RPC observations cannot establish a deterministic payment result until source independence and evidence thresholds are verified.",
        }
    return {"status": "INDETERMINATE", "chain_observation": observation}
