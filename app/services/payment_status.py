def aggregate_verification_status(payment_options: list[dict], attempts: list) -> str:
    """Aggregate alternative Payment Option observations without downgrading a verified payment."""
    option_ids = {option["option_id"] for option in payment_options}
    if not option_ids:
        return "NOT_CHECKED"
    if any(attempt.option_id in option_ids and attempt.status == "VERIFIED" for attempt in attempts):
        return "VERIFIED"

    latest_by_option = {}
    for attempt in attempts:
        if attempt.option_id in option_ids and attempt.option_id not in latest_by_option:
            latest_by_option[attempt.option_id] = attempt.status

    if not latest_by_option:
        return "NOT_CHECKED"
    if option_ids.issubset(latest_by_option) and all(
        latest_by_option[option_id] == "REJECTED" for option_id in option_ids
    ):
        return "REJECTED"
    return "INDETERMINATE"
