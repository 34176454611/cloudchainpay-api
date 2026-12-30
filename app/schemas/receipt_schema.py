import json
from importlib.resources import files

from jsonschema import Draft202012Validator, FormatChecker

_SCHEMA = json.loads(
    files("app.schemas").joinpath("payment-receipt.schema.json").read_text(encoding="utf-8")
)
_VALIDATOR = Draft202012Validator(_SCHEMA, format_checker=FormatChecker())


def validate_receipt_schema(receipt: dict) -> None:
    errors = sorted(_VALIDATOR.iter_errors(receipt), key=lambda error: list(error.absolute_path))
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.absolute_path) or "<root>"
        raise ValueError(f"Receipt Schema validation failed at {location}: {first.message}")
