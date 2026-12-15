from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from privacy_aware import PrivacyPassport
from privacy_aware.bundles import verify_bundle
from privacy_aware.models import CheckStatus


def _write_bundle(path: Path, passport_data: bytes, manifest: dict[str, Any]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("passport.json", passport_data)
        archive.writestr("manifest.json", json.dumps(manifest))


def _manifest(passport_data: bytes) -> dict[str, Any]:
    return {
        "bundle_version": "0.1",
        "entries": [
            {
                "path": "passport.json",
                "size_bytes": len(passport_data),
                "sha256": hashlib.sha256(passport_data).hexdigest(),
            }
        ],
    }


def test_bundle_rejects_non_file_and_bad_zip(tmp_path: Path) -> None:
    assert verify_bundle(tmp_path / "missing.ppass").status == CheckStatus.INVALID
    bad = tmp_path / "bad.ppass"
    bad.write_bytes(b"not a zip")
    assert verify_bundle(bad).status == CheckStatus.INVALID


@pytest.mark.parametrize(
    ("mutator", "message"),
    [
        (lambda value: value.update(bundle_version="2"), "manifest"),
        (lambda value: value.update(entries={}), "entries"),
        (lambda value: value.update(entries=["bad"]), "entry"),
        (lambda value: value["entries"].append(dict(value["entries"][0])), "Duplicate"),
        (lambda value: value["entries"].clear(), "exactly match"),
        (lambda value: value["entries"][0].update(size_bytes=0), "size mismatch"),
    ],
)
def test_bundle_rejects_malformed_manifests(
    passport: PrivacyPassport,
    tmp_path: Path,
    mutator: Any,
    message: str,
) -> None:
    data = json.dumps(passport.document.model_dump(mode="json")).encode()
    manifest = _manifest(data)
    mutator(manifest)
    target = tmp_path / f"case-{message.replace(' ', '-')}.ppass"
    _write_bundle(target, data, manifest)
    result = verify_bundle(target)
    assert result.status == CheckStatus.INVALID
    assert message.lower() in result.details[0].lower()


def test_bundle_rejects_non_object_passport(tmp_path: Path) -> None:
    data = b"[]"
    target = tmp_path / "array.ppass"
    _write_bundle(target, data, _manifest(data))
    result = verify_bundle(target)
    assert result.status == CheckStatus.INVALID
    assert "not an object" in result.details[0]


def test_bundle_requires_both_core_members(tmp_path: Path) -> None:
    target = tmp_path / "missing-manifest.ppass"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("passport.json", "{}")
    result = verify_bundle(target)
    assert result.status == CheckStatus.INVALID
    assert "must contain" in result.details[0]
