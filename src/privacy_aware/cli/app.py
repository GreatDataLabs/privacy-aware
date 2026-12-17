"""The ``privacy-aware`` command-line interface."""

from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path
from typing import Any, NoReturn

import typer

from .. import __version__
from ..asset import PrivacyAsset
from ..assurance import AssuranceContext, build_assurance_context, evaluate_opa
from ..bundles import create_bundle, verify_bundle
from ..errors import PrivacyAwareError
from ..fingerprints import inspect_asset
from ..integrations.databricks import load_databricks_snapshot, register_databricks_snapshot
from ..jsonutil import dumps_pretty, load_json, write_json
from ..logical_fingerprints import fingerprint_logical_table, load_logical_profile
from ..models import AssetType, CheckStatus, PolicyDecision, PolicyStatus, ReleaseRequest
from ..passport import PrivacyPassport
from ..policy import evaluate_policy, evaluate_release, load_policy
from ..signing import generate_keypair, key_id_for, load_public_key_pem
from ..trust import EnrollmentMode, enroll_issuer
from ..verification import verify

app = typer.Typer(
    name="privacy-aware",
    help="From privacy claims to verifiable evidence for enterprise data and AI.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
evidence_app = typer.Typer(help="Import normalized privacy evidence.", no_args_is_help=True)
policy_app = typer.Typer(help="Evaluate deterministic privacy policies.", no_args_is_help=True)
asset_app = typer.Typer(help="Register version-bound data and AI assets.", no_args_is_help=True)
passport_app = typer.Typer(help="Create, inspect, and sign PrivacyPassports.", no_args_is_help=True)
gate_app = typer.Typer(help="Evaluate deterministic release gates.", no_args_is_help=True)
report_app = typer.Typer(help="Generate human-readable evidence reports.", no_args_is_help=True)
bundle_app = typer.Typer(help="Create and verify safe portable bundles.", no_args_is_help=True)
key_app = typer.Typer(help="Generate local Ed25519 signing keys.", no_args_is_help=True)
trust_app = typer.Typer(help="Manage consumer-controlled issuer enrollment.", no_args_is_help=True)
app.add_typer(evidence_app, name="evidence")
app.add_typer(policy_app, name="policy")
app.add_typer(asset_app, name="asset")
app.add_typer(passport_app, name="passport")
app.add_typer(gate_app, name="gate")
app.add_typer(report_app, name="report")
app.add_typer(bundle_app, name="bundle")
app.add_typer(key_app, name="key")
app.add_typer(trust_app, name="trust")


def _version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(False, "--version", callback=_version, is_eager=True),
) -> None:
    """PrivacyAware reference SDK, verifier, and local release gate."""


def _emit(value: Any, *, json_output: bool) -> None:
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    if json_output:
        typer.echo(dumps_pretty(value), nl=False)
    elif isinstance(value, dict):
        for key, item in value.items():
            typer.echo(f"{key}: {item}")
    else:
        typer.echo(str(value))


def _fail(exc: Exception, code: int = 2) -> NoReturn:
    typer.echo(f"error: {exc}", err=True)
    raise typer.Exit(code=code)


def _parse_time(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise typer.BadParameter("Expected an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise typer.BadParameter("Timestamp must include a timezone")
    return parsed


@app.command("init")
def init_command(
    dataset: Path = typer.Option(..., "--dataset", exists=True, readable=True),
    dataset_name: str = typer.Option(..., "--dataset-name"),
    dataset_version: str = typer.Option("1.0.0", "--dataset-version"),
    generator: str = typer.Option("unknown", "--generator"),
    generator_version: str = typer.Option("unspecified", "--generator-version"),
    generation_method: str = typer.Option("unknown", "--generation-method"),
    issuer_id: str = typer.Option("self-declared", "--issuer-id"),
    purpose: str = typer.Option("unspecified", "--purpose"),
    destination: str = typer.Option("unspecified", "--destination"),
    output: Path = typer.Option(Path("privacy-aware.json"), "--output"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Compatibility command: create a passport and exact asset fingerprint."""

    try:
        passport = PrivacyPassport.create(
            dataset=dataset,
            dataset_name=dataset_name,
            dataset_version=dataset_version,
            generator=generator,
            generator_version=generator_version,
            generation_method=generation_method,
            issuer_id=issuer_id,
            purpose=purpose,
            destination=destination,
        )
        passport.save(output)
        _emit(
            {
                "status": "created",
                "passport": str(output),
                "passport_id": passport.document.id,
                "asset_id": passport.document.asset.id,
            },
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@app.command("validate")
def validate_command(
    passport: Path = typer.Argument(..., exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Validate Open Privacy Evidence JSON Schema and semantic constraints."""

    try:
        loaded = PrivacyPassport.load(passport)
        loaded.validate()
        _emit(
            {"status": "VALID", "passport_id": loaded.document.id, "spec_version": "0.1"},
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@app.command("fingerprint")
def fingerprint_command(
    asset: Path = typer.Argument(..., exists=True, readable=True),
    logical_profile: Path | None = typer.Option(
        None, "--logical-profile", exists=True, readable=True
    ),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Compute exact, schema, and optional experimental logical fingerprints."""

    try:
        result = inspect_asset(asset)
        fingerprints = [item.model_dump(mode="json") for item in result.fingerprints]
        if logical_profile is not None:
            logical = fingerprint_logical_table(asset, load_logical_profile(logical_profile))
            fingerprints.append(logical.model_dump(mode="json"))
        payload = {
            "artifact_format": result.artifact_format,
            "record_count": result.record_count,
            "fingerprints": fingerprints,
            "artifacts": [item.model_dump(mode="json") for item in result.artifacts],
        }
        _emit(payload, json_output=json_output)
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@asset_app.command("register")
def asset_register_command(
    source: Path = typer.Option(..., "--file", exists=True, readable=True),
    name: str = typer.Option(..., "--name"),
    version: str = typer.Option(..., "--version"),
    asset_type: AssetType = typer.Option(AssetType.STRUCTURED_DATASET, "--type"),
    assessment_scope: str = typer.Option("entire_artifact", "--scope"),
    snapshot_id: str | None = typer.Option(None, "--snapshot-id"),
    output: Path = typer.Option(Path("asset.json"), "--output"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Register and fingerprint one immutable asset version."""

    try:
        asset = PrivacyAsset.from_file(
            source,
            name=name,
            version=version,
            asset_type=asset_type,
            assessment_scope=assessment_scope,
            immutable_snapshot_id=snapshot_id,
        )
        asset.save(output)
        _emit(
            {
                "status": "registered",
                "asset_id": asset.identity.id,
                "asset_version": asset.identity.version,
                "registration": str(output),
            },
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@asset_app.command("import-databricks")
def asset_import_databricks_command(
    descriptor: Path = typer.Option(..., "--descriptor", exists=True, readable=True),
    assessment_scope: str = typer.Option("entire_artifact", "--scope"),
    output: Path = typer.Option(Path("asset.json"), "--output"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Register an exported Unity Catalog Delta snapshot without claiming a live query."""

    try:
        snapshot = load_databricks_snapshot(descriptor)
        asset = register_databricks_snapshot(snapshot, assessment_scope=assessment_scope)
        asset.save(output)
        _emit(
            {
                "status": "registered",
                "asset_id": asset.identity.id,
                "asset_version": asset.identity.version,
                "immutable_snapshot_id": asset.identity.immutable_snapshot_id,
                "live_platform_verified": False,
                "registration": str(output),
            },
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@passport_app.command("create")
def passport_create_command(
    asset: Path = typer.Option(..., "--asset", exists=True, readable=True),
    purpose: str = typer.Option(..., "--purpose"),
    destination: str = typer.Option(..., "--destination"),
    issuer_id: str = typer.Option("self-declared", "--issuer-id"),
    consumer_id: str | None = typer.Option(None, "--consumer-id"),
    consumer_class: str | None = typer.Option(None, "--consumer-class"),
    output: Path = typer.Option(Path("passport.json"), "--output"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Create a context-bound PrivacyPassport from an asset registration."""

    try:
        registration = PrivacyAsset.load(asset)
        passport = PrivacyPassport.create(
            asset=registration,
            purpose=purpose,
            destination=destination,
            consumer_id=consumer_id,
            consumer_class=consumer_class,
            issuer_id=issuer_id,
        )
        passport.save(output)
        _emit(
            {
                "status": "created",
                "passport_id": passport.document.id,
                "asset_id": passport.document.asset.id,
                "passport": str(output),
            },
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@passport_app.command("inspect")
def passport_inspect_command(
    passport: Path = typer.Argument(..., exists=True, readable=True),
) -> None:
    """Print a validated PrivacyPassport as canonical pretty JSON."""

    try:
        loaded = PrivacyPassport.load(passport)
        typer.echo(dumps_pretty(loaded.document.model_dump(mode="json")), nl=False)
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@evidence_app.command("import")
def evidence_import_command(
    passport: Path = typer.Option(..., "--passport", exists=True, readable=True),
    report: Path = typer.Option(..., "--report", exists=True, readable=True),
    adapter: str = typer.Option("generic", "--adapter"),
    output: Path | None = typer.Option(None, "--output"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Normalize and attach one evidence report."""

    try:
        loaded = PrivacyPassport.load(passport)
        loaded.add_evidence(report, adapter=adapter)
        destination = output or passport
        loaded.save(destination)
        record = loaded.document.evidence[-1]
        _emit(
            {"status": "imported", "evidence_id": record.id, "passport": str(destination)},
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@evidence_app.command("anonymeter-singling-out")
def anonymeter_singling_out_command(
    original: Path = typer.Option(..., "--original", exists=True, readable=True),
    synthetic: Path = typer.Option(..., "--synthetic", exists=True, readable=True),
    control: Path = typer.Option(..., "--control", exists=True, readable=True),
    output: Path = typer.Option(..., "--output"),
    scope: str = typer.Option(..., "--scope"),
    n_attacks: int = typer.Option(100, "--n-attacks", min=1),
    n_cols: int = typer.Option(3, "--n-cols", min=1),
    mode: str = typer.Option("multivariate", "--mode"),
    seed: int | None = typer.Option(0, "--seed"),
    max_attempts: int = typer.Option(10_000, "--max-attempts", min=1),
    overwrite: bool = typer.Option(False, "--overwrite"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Run the optional native Anonymeter boundary and emit aggregate evidence."""

    try:
        from ..adapters.anonymeter import run_singling_out_evaluation

        destination = run_singling_out_evaluation(
            original=original,
            synthetic=synthetic,
            control=control,
            output=output,
            scope=scope,
            n_attacks=n_attacks,
            n_cols=n_cols,
            mode=mode,
            seed=seed,
            max_attempts=max_attempts,
            overwrite=overwrite,
        )
        _emit({"status": "evaluated", "report": str(destination)}, json_output=json_output)
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@evidence_app.command("presidio-scan")
def presidio_scan_command(
    dataset: Path = typer.Option(..., "--dataset", exists=True, readable=True),
    output: Path = typer.Option(..., "--output"),
    scope: str = typer.Option(..., "--scope"),
    language: str = typer.Option("en", "--language"),
    score_threshold: float = typer.Option(0.35, "--score-threshold", min=0, max=1),
    overwrite: bool = typer.Option(False, "--overwrite"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Run optional Presidio recognizers and emit aggregate-only evidence."""

    try:
        from ..adapters.presidio import run_presidio_scan

        destination = run_presidio_scan(
            dataset=dataset,
            output=output,
            scope=scope,
            language=language,
            score_threshold=score_threshold,
            overwrite=overwrite,
        )
        _emit({"status": "evaluated", "report": str(destination)}, json_output=json_output)
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@passport_app.command("sign")
def sign_command(
    passport: Path = typer.Option(..., "--passport", exists=True, readable=True),
    key: Path = typer.Option(..., "--key", exists=True, readable=True),
    issuer_id: str = typer.Option(..., "--issuer-id"),
    issuer_role: str = typer.Option("producer", "--issuer-role"),
    expires_at: str | None = typer.Option(None, "--expires-at"),
    output: Path | None = typer.Option(None, "--output"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Attach an Ed25519 DSSE attestation."""

    try:
        loaded = PrivacyPassport.load(passport)
        loaded.sign(
            private_key_path=key,
            issuer_id=issuer_id,
            issuer_role=issuer_role,
            expires_at=_parse_time(expires_at),
        )
        destination = output or passport
        loaded.save(destination)
        attestation = loaded.document.attestations[-1]
        _emit(
            {
                "status": "signed",
                "key_id": attestation.key_id,
                "passport": str(destination),
            },
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@app.command("verify")
def verify_command(
    passport: Path = typer.Option(..., "--passport", exists=True, readable=True),
    asset: Path | None = typer.Option(None, "--asset", "--dataset", exists=True, readable=True),
    trust_store: Path | None = typer.Option(None, "--trust-store", exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Verify asset, evidence, signature, identity, trust, authorization, and freshness."""

    result = verify(passport=passport, asset=asset, trust_store=trust_store)
    _emit(result, json_output=json_output)
    invalid = any(
        check.status == CheckStatus.INVALID
        for check in [
            result.spec_validity,
            result.asset_integrity,
            result.evidence_integrity,
            result.signature_validity,
            result.issuer_trust,
            result.evidence_completeness,
            result.evidence_freshness,
            result.issuer_identity,
            result.issuer_authorization,
            result.revocation_status,
            result.assessment_applicability,
            result.claim_consistency,
            result.scientific_review_status,
        ]
    )
    if invalid:
        raise typer.Exit(code=3)


@policy_app.command("check")
def policy_check_command(
    passport: Path = typer.Option(..., "--passport", exists=True, readable=True),
    policy: Path = typer.Option(..., "--policy", exists=True, readable=True),
    asset: Path | None = typer.Option(None, "--asset", "--dataset", exists=True, readable=True),
    trust_store: Path | None = typer.Option(None, "--trust-store", exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Evaluate a consumer policy; only PASS exits zero."""

    verification = (
        verify(passport=passport, asset=asset, trust_store=trust_store)
        if asset is not None or trust_store is not None
        else None
    )
    decision = evaluate_policy(
        passport=passport,
        policy=policy,
        verification=verification,
    )
    _emit(decision, json_output=json_output)
    if decision.status != PolicyStatus.PASS:
        raise typer.Exit(code=4)


@policy_app.command("validate")
def policy_validate_command(
    policy: Path = typer.Argument(..., exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Validate a PrivacyAware policy without evaluating a release."""

    try:
        value = load_policy(policy)
        _emit(
            {
                "status": "VALID",
                "policy_id": value.get("policy_id", "unnamed-policy"),
                "policy_version": value["policy_version"],
            },
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@policy_app.command("context")
def policy_context_command(
    passport: Path = typer.Option(..., "--passport", exists=True, readable=True),
    purpose: str = typer.Option(..., "--purpose"),
    destination: str = typer.Option(..., "--destination"),
    output: Path = typer.Option(..., "--output"),
    consumer_id: str | None = typer.Option(None, "--consumer-id"),
    consumer_class: str | None = typer.Option(None, "--consumer-class"),
    asset: Path | None = typer.Option(None, "--asset", exists=True, readable=True),
    trust_store: Path | None = typer.Option(None, "--trust-store", exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Export a versioned engine-neutral policy input."""

    try:
        loaded = PrivacyPassport.load(passport)
        verification = verify(passport=loaded, asset=asset, trust_store=trust_store)
        request = ReleaseRequest(
            asset_id=loaded.document.asset.id,
            asset_version=loaded.document.asset.version,
            purpose=purpose,
            destination=destination,
            consumer_id=consumer_id,
            consumer_class=consumer_class,
        )
        context = build_assurance_context(
            passport=loaded,
            request=request,
            verification=verification,
        )
        write_json(output, context.model_dump(mode="json"))
        _emit(
            {"status": "CREATED", "output": str(output), "context_digest": context.context_digest},
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@policy_app.command("opa-evaluate")
def policy_opa_evaluate_command(
    context: Path = typer.Option(..., "--context", exists=True, readable=True),
    rego: Path = typer.Option(..., "--rego", exists=True, readable=True),
    query: str = typer.Option("data.privacyaware.release", "--query"),
    executable: str = typer.Option("opa", "--opa-executable"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Evaluate a normalized assurance context with an installed OPA runtime."""

    try:
        parsed = AssuranceContext.model_validate(load_json(context))
        decision = evaluate_opa(
            context=parsed,
            policy_path=rego,
            query=query,
            executable=executable,
        )
        _emit(decision, json_output=json_output)
        if decision.status != PolicyStatus.PASS:
            raise typer.Exit(code=4)
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc, code=4)


@gate_app.command("evaluate")
def gate_evaluate_command(
    passport: Path = typer.Option(..., "--passport", exists=True, readable=True),
    policy: Path = typer.Option(..., "--policy", exists=True, readable=True),
    purpose: str = typer.Option(..., "--purpose"),
    destination: str = typer.Option(..., "--destination"),
    consumer_id: str | None = typer.Option(None, "--consumer-id"),
    consumer_class: str | None = typer.Option(None, "--consumer-class"),
    asset: Path | None = typer.Option(None, "--asset", exists=True, readable=True),
    trust_store: Path | None = typer.Option(None, "--trust-store", exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Evaluate a purpose-, destination-, consumer-, and asset-bound release request."""

    verification = verify(passport=passport, asset=asset, trust_store=trust_store)
    decision = evaluate_release(
        passport=passport,
        policy=policy,
        purpose=purpose,
        destination=destination,
        consumer_id=consumer_id,
        consumer_class=consumer_class,
        verification=verification,
    )
    _emit(decision, json_output=json_output)
    if decision.status != PolicyStatus.PASS:
        raise typer.Exit(code=4)


@gate_app.command("enforce")
def gate_enforce_command(
    decision: Path = typer.Argument(..., exists=True, readable=True),
    passport: Path | None = typer.Option(None, "--passport", exists=True, readable=True),
    policy: Path | None = typer.Option(None, "--policy", exists=True, readable=True),
    asset: Path | None = typer.Option(None, "--asset", exists=True, readable=True),
    trust_store: Path | None = typer.Option(None, "--trust-store", exists=True, readable=True),
    purpose: str | None = typer.Option(None, "--purpose"),
    destination: str | None = typer.Option(None, "--destination"),
    consumer_id: str | None = typer.Option(None, "--consumer-id"),
    consumer_class: str | None = typer.Option(None, "--consumer-class"),
    trust_decision_record: bool = typer.Option(
        False,
        "--trust-decision-record",
        help="Accept stored-only enforcement because external controls authenticate the record.",
    ),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Fail closed unless current inputs pass or protected storage authenticates the decision."""

    try:
        value = load_json(decision)
        parsed = PolicyDecision.model_validate(value)
        parsed.require_pass()
        recheck_values = [passport, policy, asset, purpose, destination]
        if not any(item is not None for item in recheck_values) and not trust_decision_record:
            raise ValueError(
                "Stored decision records are not authenticated by their binding digest; provide "
                "all current recheck inputs or explicitly use --trust-decision-record only with "
                "protected, authenticated storage"
            )
        if any(item is not None for item in recheck_values):
            if (
                passport is None
                or policy is None
                or asset is None
                or purpose is None
                or destination is None
            ):
                raise ValueError(
                    "Recheck requires --passport, --policy, --asset, --purpose, and --destination"
                )
            current_verification = verify(passport=passport, asset=asset, trust_store=trust_store)
            current = evaluate_release(
                passport=passport,
                policy=policy,
                purpose=purpose,
                destination=destination,
                consumer_id=consumer_id,
                consumer_class=consumer_class,
                verification=current_verification,
            )
            current.require_pass()
            if current.request_digest != parsed.request_digest:
                raise ValueError(
                    "Stored decision does not bind the current asset, evidence, policy, trust, or context"
                )
        _emit(
            {
                "status": "ENFORCED",
                "binding_digest": parsed.binding_digest,
                "expires_at": parsed.expires_at.isoformat() if parsed.expires_at else None,
            },
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc, code=4)


@report_app.command("generate")
def report_command(
    passport: Path = typer.Option(..., "--passport", exists=True, readable=True),
    output: Path = typer.Option(..., "--output"),
    format: str = typer.Option("markdown", "--format"),
    asset: Path | None = typer.Option(None, "--asset", "--dataset", exists=True, readable=True),
    trust_store: Path | None = typer.Option(None, "--trust-store", exists=True, readable=True),
) -> None:
    """Export a human-readable report with interpretation boundaries."""

    try:
        loaded = PrivacyPassport.load(passport)
        verification = (
            verify(passport=loaded, asset=asset, trust_store=trust_store)
            if asset is not None or trust_store is not None
            else None
        )
        loaded.export_report(output, format=format, verification=verification)
        typer.echo(f"Wrote {output}")
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@bundle_app.command("create")
def bundle_create_command(
    passport: Path = typer.Option(..., "--passport", exists=True, readable=True),
    output: Path = typer.Option(..., "--output"),
    evidence: list[Path] = typer.Option([], "--evidence", exists=True, readable=True),
    report: list[Path] = typer.Option([], "--report", exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Create a non-extracting, manifest-bound portable bundle."""

    try:
        result = create_bundle(
            passport=passport,
            output=output,
            evidence=list(evidence),
            reports=list(report),
        )
        _emit({"status": "created", "bundle": str(result)}, json_output=json_output)
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc, code=5)


@bundle_app.command("verify")
def bundle_verify_command(
    bundle: Path = typer.Argument(..., exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Verify bundle paths, limits, manifest hashes, and bundled passport."""

    result = verify_bundle(bundle)
    _emit(result, json_output=json_output)
    if result.status != CheckStatus.VALID:
        raise typer.Exit(code=5)


@key_app.command("generate")
def key_generate_command(
    private_key: Path = typer.Option(..., "--private-key"),
    public_key: Path = typer.Option(..., "--public-key"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Generate a new local Ed25519 key pair; existing files are never overwritten."""

    try:
        key_id = generate_keypair(private_key, public_key)
        _emit(
            {"status": "created", "key_id": key_id, "public_key": str(public_key)},
            json_output=json_output,
        )
    except (PrivacyAwareError, OSError, ValueError) as exc:
        _fail(exc)


@key_app.command("identify")
def key_identify_command(
    public_key: Path = typer.Argument(..., exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Compute the stable key ID used by trust stores."""

    try:
        key = load_public_key_pem(public_key.read_text(encoding="ascii"))
        _emit({"key_id": key_id_for(key)}, json_output=json_output)
    except (PrivacyAwareError, OSError, ValueError, UnicodeError) as exc:
        _fail(exc)


@trust_app.command("enroll")
def trust_enroll_command(
    public_key: Path = typer.Option(..., "--public-key", exists=True, readable=True),
    issuer_id: str = typer.Option(..., "--issuer-id"),
    trust_store: Path = typer.Option(..., "--trust-store"),
    audit_log: Path = typer.Option(..., "--audit-log"),
    mode: EnrollmentMode = typer.Option(..., "--mode", case_sensitive=False),
    actor: str = typer.Option(..., "--actor"),
    source: str = typer.Option(..., "--source"),
    authorized_role: list[str] = typer.Option(..., "--authorized-role"),
    authorized_claim_type: list[str] = typer.Option(..., "--authorized-claim-type"),
    authorized_scope: list[str] = typer.Option(..., "--authorized-scope"),
    expected_key_id: str | None = typer.Option(None, "--expected-key-id"),
    acknowledge_tofu_risk: bool = typer.Option(False, "--acknowledge-tofu-risk"),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Enroll an issuer explicitly or through acknowledged trust on first use."""

    try:
        event = enroll_issuer(
            public_key_path=public_key,
            issuer_id=issuer_id,
            trust_store_path=trust_store,
            audit_log_path=audit_log,
            mode=mode,
            actor=actor,
            source=source,
            authorized_roles=authorized_role,
            authorized_claim_types=authorized_claim_type,
            authorized_scopes=authorized_scope,
            expected_key_id=expected_key_id,
            acknowledge_tofu_risk=acknowledge_tofu_risk,
        )
        _emit(event, json_output=json_output)
    except (PrivacyAwareError, OSError, ValueError, UnicodeError) as exc:
        _fail(exc)


@app.command("doctor")
def doctor_command(json_output: bool = typer.Option(False, "--json")) -> None:
    """Report local runtime and built-in evidence adapter readiness."""

    _emit(
        {
            "status": "READY",
            "privacy_aware_version": __version__,
            "python": sys.version.split()[0],
            "built_in_adapters": ["generic", "anonymeter", "presidio"],
            "network_required_for_core_workflow": False,
        },
        json_output=json_output,
    )


if __name__ == "__main__":  # pragma: no cover
    app()
