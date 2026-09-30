import json
import logging
import sys

from app.logging_setup import JsonFormatter, RedactSecretsFilter
from app.redact import redact, redact_obj

# Fake credentials, assembled at runtime so secret scanners don't flag this file.
GH_TOKEN = "ghp_" + "A1b2C3d4" * 5
AWS_KEY = "AKIA" + "FAKEFAKEFAKE1234"


def test_known_token_formats_are_masked():
    assert redact(f"token {GH_TOKEN} leaked") == "token ghp_**** leaked"
    assert redact(f"key={AWS_KEY}") == "key=AKIA****"
    assert redact("Authorization: Bearer abcdefghijklmnop") == "Authorization: Bearer abcd****"


def test_key_value_and_url_passwords_are_masked():
    assert redact('password="hunter2hunter2"') == 'password="hunt****"'
    assert redact("postgresql://app:s3cretpass@db/x") == "postgresql://app:s3cr****@db/x"


def test_overlapping_rules_mask_once():
    assert redact(f"token={GH_TOKEN}") == "token=ghp_****"


def test_nested_structures_and_sensitive_keys_are_redacted():
    out = redact_obj({"note": f"leaked {GH_TOKEN}", "api_key": "short", "items": [{"password": "hunter2"}], "n": 3})
    assert out == {"note": "leaked ghp_****", "api_key": "shor****", "items": [{"password": "hunt****"}], "n": 3}


def test_ci_tokens_are_masked():
    assert redact("Bearer-less cst_" + "k" * 43) == "Bearer-less cst_****"


def test_plain_text_untouched():
    text = "scan 42 finished: 3 high findings in src/app.py"
    assert redact(text) == text


def test_log_records_are_redacted_including_args_and_tracebacks():
    record = logging.LogRecord("t", logging.ERROR, __file__, 1, "got %s", (GH_TOKEN,), None)
    try:
        raise ValueError(f"bad api_key={GH_TOKEN}")
    except ValueError:
        record.exc_info = sys.exc_info()
    RedactSecretsFilter().filter(record)
    line = JsonFormatter().format(record)
    assert GH_TOKEN not in line
    assert "ghp_****" in line


def test_configured_logging_masks_secrets_from_every_logger(capsys):
    """End to end through setup_logging(): uvicorn's access/error loggers and app loggers all pass the filter."""
    from app.logging_setup import setup_logging

    root = logging.getLogger()
    saved = root.handlers[:], root.level
    try:
        setup_logging("INFO")
        logging.getLogger("uvicorn.access").info('%s - "GET /api/x?token=%s HTTP/1.1" 200', "10.0.0.1", GH_TOKEN)
        logging.getLogger("uvicorn.error").error("upstream said: Authorization: Bearer %s", GH_TOKEN)
        try:
            raise RuntimeError(f"db url postgresql://app:{GH_TOKEN}@db/x")
        except RuntimeError:
            logging.getLogger("commitshield").exception("request failed")
    finally:
        root.handlers[:], root.level = saved
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line.startswith("{")]
    assert len(lines) == 3 and all(GH_TOKEN not in json.dumps(entry) for entry in lines)
    assert "ghp_****" in lines[0]["msg"] and "Bearer ghp_****" in lines[1]["msg"] and "exc" in lines[2]
