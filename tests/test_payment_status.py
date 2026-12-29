from types import SimpleNamespace

from app.services.payment_status import aggregate_verification_status


OPTIONS = [{"option_id": "eth"}, {"option_id": "tron"}]


def attempt(option_id, status):
    return SimpleNamespace(option_id=option_id, status=status)


def test_no_observations_are_not_checked():
    assert aggregate_verification_status(OPTIONS, []) == "NOT_CHECKED"


def test_verified_option_is_sticky_across_other_option_attempts():
    attempts = [
        attempt("eth", "VERIFIED"),
        attempt("tron", "INDETERMINATE"),
        attempt("eth", "REJECTED"),
    ]
    assert aggregate_verification_status(OPTIONS, attempts) == "VERIFIED"


def test_single_rejected_option_does_not_reject_alternative_payment_option():
    assert aggregate_verification_status(OPTIONS, [attempt("eth", "REJECTED")]) == "INDETERMINATE"


def test_all_options_rejected_results_in_rejected():
    attempts = [attempt("eth", "REJECTED"), attempt("tron", "REJECTED")]
    assert aggregate_verification_status(OPTIONS, attempts) == "REJECTED"


def test_latest_nonverified_option_attempt_is_used_for_rejection_aggregation():
    attempts = [
        attempt("eth", "REJECTED"),
        attempt("tron", "REJECTED"),
        attempt("tron", "INDETERMINATE"),
    ]
    assert aggregate_verification_status(OPTIONS, attempts) == "INDETERMINATE"
