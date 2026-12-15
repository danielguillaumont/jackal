"""Fail-closed boot validation (SECURITY_REVIEW §1.1)."""

from __future__ import annotations

import base64
import os
from dataclasses import replace

import pytest

from app.core.boot import InsecureBootError, check_settings, enforce_boot
from app.core.config import DEV_JWT_SECRET, DEV_SIGNING_KEY, Settings

STRONG_A = "A7" + "q9Z-k2Vm4Xp8Lw3Rt6Ny1Bc5Df0Gh" + "JK"
STRONG_B = "Z3" + "m8Q-w1Vn5Xp2Lk7Rt4Ny9Bc6Df3Gh" + "LM"
GOOD_SEAL = base64.b64encode(b"\x01" * 32).decode()


def _prod(**over: object) -> Settings:
    base = dict(
        env="prod",
        jwt_secret=STRONG_A,
        signing_key=STRONG_B,
        seal_key=GOOD_SEAL,
        cors_origins=["https://ui.example"],
    )
    base.update(over)
    return replace(Settings(), **base)  # type: ignore[arg-type]


def test_dev_defaults_are_allowed_in_dev() -> None:
    s = replace(
        Settings(), env="dev", jwt_secret=DEV_JWT_SECRET, signing_key=DEV_SIGNING_KEY, seal_key=""
    )
    # No raise in dev; findings are advisory only.
    findings = enforce_boot(s)
    assert any(f.code == "jwt_secret_default" for f in findings)


def test_prod_refuses_dev_jwt_secret() -> None:
    with pytest.raises(InsecureBootError) as exc:
        enforce_boot(_prod(jwt_secret=DEV_JWT_SECRET))
    assert "jwt_secret_default" in str(exc.value)


def test_prod_refuses_dev_signing_key() -> None:
    with pytest.raises(InsecureBootError):
        enforce_boot(_prod(signing_key=DEV_SIGNING_KEY))


def test_prod_refuses_reused_keys() -> None:
    with pytest.raises(InsecureBootError) as exc:
        enforce_boot(_prod(jwt_secret=STRONG_A, signing_key=STRONG_A))
    assert "keys_reused" in str(exc.value)


def test_prod_refuses_short_secret() -> None:
    with pytest.raises(InsecureBootError):
        enforce_boot(_prod(jwt_secret="short"))


def test_prod_refuses_unset_seal_key() -> None:
    with pytest.raises(InsecureBootError) as exc:
        enforce_boot(_prod(seal_key=""))
    assert "seal_key_unset" in str(exc.value)


def test_prod_refuses_invalid_seal_key() -> None:
    with pytest.raises(InsecureBootError):
        enforce_boot(_prod(seal_key="not-base64!!"))


def test_prod_refuses_cors_wildcard() -> None:
    with pytest.raises(InsecureBootError) as exc:
        enforce_boot(_prod(cors_origins=["*"]))
    assert "cors_wildcard" in str(exc.value)


def test_prod_accepts_strong_config() -> None:
    assert enforce_boot(_prod()) == [] or all(f.level != "error" for f in enforce_boot(_prod()))


def test_is_production_detects_envs() -> None:
    assert replace(Settings(), env="prod").is_production()
    assert replace(Settings(), env="staging").is_production()
    assert not replace(Settings(), env="dev").is_production()


def test_posture_endpoint_reports_dev_keys(client, users) -> None:  # type: ignore[no-untyped-def]
    r = client.get("/health/posture", headers=users.headers("lead"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["jwt_key_is_dev_default"] is True
    assert body["seal_is_dev_key"] is True
    assert body["secrets_ok"] is False
    # No secret value is ever returned.
    assert DEV_JWT_SECRET not in r.text and DEV_SIGNING_KEY not in r.text


def test_posture_endpoint_is_lead_only(client, users) -> None:  # type: ignore[no-untyped-def]
    assert client.get("/health/posture", headers=users.headers("operator")).status_code == 403
    assert client.get("/health/posture").status_code == 401


def test_create_app_boots_in_dev() -> None:
    # The test suite sets no JACKAL_ENV, so create_app() must not raise on dev defaults.
    assert os.environ.get("JACKAL_ENV") in (None, "", "dev")
    from app.main import create_app

    assert create_app() is not None


def test_check_settings_is_pure() -> None:
    s = _prod()
    assert check_settings(s) == check_settings(s)
