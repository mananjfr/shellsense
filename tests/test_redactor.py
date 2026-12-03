"""Tests for Secret & Credential Leak Detector + Redactor (Stage 1)."""

from pathlib import Path

from core.pipeline import ShellSensePipeline
from core.redactor import REDACTED_TOKEN, SecretRedactor, shannon_entropy
from core.storage import LocalStorage


def test_cli_flag_and_auth_header_redaction():
    redactor = SecretRedactor()
    cases = [
        ("mycli --token supersecretvalue123", "supersecretvalue123"),
        ("login --password=MyPassword99!", "MyPassword99!"),
        ("db --pwd topsecretpwd", "topsecretpwd"),
        ("svc --api-key=abc123keyvalue", "abc123keyvalue"),
        ("app --secret myclientsecret", "myclientsecret"),
        ("curl -u alice:s3cr3tp4ss https://example.com", "s3cr3tp4ss"),
        ("curl -H 'Authorization: Bearer tok_9876543210abcdef' https://api.example.com", "tok_9876543210abcdef"),
    ]
    for raw, secret in cases:
        res = redactor.redact_command(raw)
        assert res.has_leak is True
        assert res.alert_title == "SECRET LEAK WARNING"
        assert secret not in res.redacted_command
        assert REDACTED_TOKEN in res.redacted_command


def test_known_prefixes_redacted():
    redactor = SecretRedactor()
    ghp = "ghp_1234567890abcdefGHIJKL"
    akia = "AKIAIOSFODNN7EXAMPLE"
    sk = "sk-proj1234567890abcdef"
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

    for token in (ghp, akia, sk, jwt):
        res = redactor.redact_command(f"export CRED={token}")
        assert res.has_leak is True
        assert token not in res.redacted_command
        assert REDACTED_TOKEN in res.redacted_command


def test_env_stdout_secret_exposure_warnings():
    redactor = SecretRedactor()
    for cmd in ("env", "printenv", "echo $AWS_SECRET_ACCESS_KEY", "cat .env"):
        res = redactor.redact_command(cmd)
        assert res.has_leak is True
        assert res.alert_title == "SECRET LEAK WARNING"


def test_high_entropy_token_redacted_but_paths_preserved():
    redactor = SecretRedactor()
    secret_tok = "aB9xK2mP8qL4zR7vW1nY5cT0jF3hD"
    assert shannon_entropy(secret_tok) > 4.2

    res = redactor.redact_command(f"curl -H 'X-Key: {secret_tok}' /usr/local/bin/deploy_application.sh")
    assert res.has_leak is True
    assert secret_tok not in res.redacted_command
    assert "/usr/local/bin/deploy_application.sh" in res.redacted_command
    assert res.max_entropy > 4.2


def test_pipeline_redacts_before_persisting_to_disk(tmp_path: Path):
    storage = LocalStorage(base_dir=tmp_path)
    pipeline = ShellSensePipeline(storage=storage, live_probe=False, resolve_dns=False)
    secret = "ghp_SuperSecretToken9876543210"
    event = pipeline.process_event(
        {
            "command": f"git clone https://user:{secret}@github.com/org/repo.git",
            "exit_code": 0,
            "cwd": str(tmp_path),
            "pid": 1234,
        }
    )

    assert secret not in event["command"]
    assert REDACTED_TOKEN in event["command"]
    disk_text = storage.events_path.read_text(encoding="utf-8")
    assert secret not in disk_text
    assert REDACTED_TOKEN in disk_text
