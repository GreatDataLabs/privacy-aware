from __future__ import annotations

import json
import zipfile
from pathlib import Path

from privacy_aware import PrivacyPassport
from privacy_aware.bundles import create_bundle, verify_bundle
from privacy_aware.models import CheckStatus


def test_bundle_round_trip(passport: PrivacyPassport, tmp_path: Path) -> None:
    passport_path = tmp_path / "passport.json"
    passport.save(passport_path)
    bundle = tmp_path / "dataset.ppass"
    create_bundle(passport=passport_path, output=bundle)
    result = verify_bundle(bundle)
    assert result.status == CheckStatus.VALID
    assert result.passport_id == passport.document.id


def test_bundle_rejects_path_traversal(tmp_path: Path) -> None:
    bundle = tmp_path / "unsafe.ppass"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("passport.json", "{}")
        archive.writestr("manifest.json", '{"bundle_version":"0.1","entries":[]}')
        archive.writestr("../escape", "bad")
    result = verify_bundle(bundle)
    assert result.status == CheckStatus.INVALID
    assert "Unsafe" in result.details[0]


def test_bundle_detects_manifest_tampering(passport: PrivacyPassport, tmp_path: Path) -> None:
    passport_path = tmp_path / "passport.json"
    passport.save(passport_path)
    bundle = tmp_path / "tampered.ppass"
    with zipfile.ZipFile(bundle, "w") as archive:
        data = passport_path.read_bytes()
        archive.writestr("passport.json", data)
        archive.writestr(
            "manifest.json",
            json.dumps(
                {
                    "bundle_version": "0.1",
                    "entries": [
                        {"path": "passport.json", "size_bytes": len(data), "sha256": "0" * 64}
                    ],
                }
            ),
        )
    result = verify_bundle(bundle)
    assert result.status == CheckStatus.INVALID
    assert "digest mismatch" in result.details[0]


def test_bundle_creation_refuses_overwrite(passport: PrivacyPassport, tmp_path: Path) -> None:
    passport_path = tmp_path / "passport.json"
    passport.save(passport_path)
    output = tmp_path / "exists.ppass"
    output.write_bytes(b"existing")
    from privacy_aware.errors import BundleSecurityError

    try:
        create_bundle(passport=passport_path, output=output)
    except BundleSecurityError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected overwrite refusal")
    assert output.read_bytes() == b"existing"
