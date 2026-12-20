"""SLSA v1.0 Provenance Attestor & Cryptographic Level-3 Supply Chain Verifier."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
import hashlib
import hmac
import json
import re
import time


IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PROVENANCE_V1_TYPE = "https://slsa.dev/provenance/v1"
DEFAULT_TRUSTED_BUILDERS = (
    "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml",
    "https://cloudbuild.googleapis.com/GoogleHostedWorker",
)
DEFAULT_TRUSTED_OIDC_ISSUERS = (
    "https://token.actions.githubusercontent.com",
    "https://accounts.google.com",
)


@dataclass
class ProvenanceVerificationResult:
    """Result returned after verifying an image digest against an in-toto SLSA attestation."""

    image_ref: str
    expected_digest: str
    verified: bool
    slsa_level: int
    builder_id: str
    source_repo: str
    commit_sha: str
    oidc_issuer: str
    failures: List[str] = field(default_factory=list)


class SLSAProvenanceVerifier:
    """Creates and verifies SLSA v1.0 Level 3 in-toto provenance attestations."""

    def __init__(
        self,
        signing_secret: bytes = b"guardian-slsa-l3-signing-key-v1",
        trusted_builders: Tuple[str, ...] = DEFAULT_TRUSTED_BUILDERS,
        trusted_oidc_issuers: Tuple[str, ...] = DEFAULT_TRUSTED_OIDC_ISSUERS,
        allowed_source_prefixes: Tuple[str, ...] = ("https://github.com/shrutibawase/",),
    ) -> None:
        self._signing_secret = signing_secret
        self.trusted_builders = set(trusted_builders)
        self.trusted_oidc_issuers = set(trusted_oidc_issuers)
        self.allowed_source_prefixes = allowed_source_prefixes

    @staticmethod
    def _canonical_json(payload: Dict[str, object]) -> bytes:
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _sign_statement(self, statement: Dict[str, object]) -> str:
        digest = hmac.new(
            self._signing_secret,
            self._canonical_json(statement),
            hashlib.sha256,
        ).hexdigest()
        return f"hmac-sha256:{digest}"

    def attest_artifact(
        self,
        image_name: str,
        sha256_digest: str,
        source_repo: str,
        commit_sha: str,
        builder_id: str = DEFAULT_TRUSTED_BUILDERS[0],
        oidc_issuer: str = DEFAULT_TRUSTED_OIDC_ISSUERS[0],
        workflow_ref: str = ".github/workflows/release.yml",
    ) -> Dict[str, object]:
        """Generate a signed in-toto SLSA v1.0 provenance envelope for a container image."""
        clean_digest = sha256_digest.replace("sha256:", "")
        statement: Dict[str, object] = {
            "_type": IN_TOTO_STATEMENT_TYPE,
            "subject": [
                {
                    "name": image_name,
                    "digest": {"sha256": clean_digest},
                }
            ],
            "predicateType": SLSA_PROVENANCE_V1_TYPE,
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/container/v1",
                    "externalParameters": {
                        "workflow": {
                            "repository": source_repo,
                            "path": workflow_ref,
                            "ref": f"refs/heads/main",
                        }
                    },
                    "resolvedDependencies": [
                        {
                            "uri": f"git+{source_repo}",
                            "digest": {"gitCommit": commit_sha},
                        }
                    ],
                },
                "runDetails": {
                    "builder": {
                        "id": builder_id,
                    },
                    "metadata": {
                        "invocationId": f"inv-{clean_digest[:12]}",
                        "startedOn": int(time.time()),
                        "oidcIssuer": oidc_issuer,
                    },
                },
            },
        }
        return {
            "payloadType": "application/vnd.in-toto+json",
            "statement": statement,
            "signature": self._sign_statement(statement),
        }

    def verify_attestation(
        self,
        image_ref: str,
        expected_sha256: str,
        envelope: Dict[str, object],
    ) -> ProvenanceVerificationResult:
        """Verify cryptographic signature, subject digest, trusted builder, OIDC, and source commit."""
        failures: List[str] = []
        statement = envelope.get("statement")
        signature = str(envelope.get("signature", ""))

        if not isinstance(statement, dict):
            return ProvenanceVerificationResult(
                image_ref=image_ref,
                expected_digest=expected_sha256,
                verified=False,
                slsa_level=0,
                builder_id="",
                source_repo="",
                commit_sha="",
                oidc_issuer="",
                failures=["Missing in-toto statement dictionary"],
            )

        expected_sig = self._sign_statement(statement)
        if not hmac.compare_digest(signature, expected_sig):
            failures.append("Cryptographic DSSE signature verification failed (possible attestation tampering)")

        if statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
            failures.append(f"Unsupported statement _type: {statement.get('_type')}")

        if statement.get("predicateType") != SLSA_PROVENANCE_V1_TYPE:
            failures.append(f"Unsupported predicateType: {statement.get('predicateType')}")

        clean_expected = expected_sha256.replace("sha256:", "")
        subjects = statement.get("subject", [])
        digest_matched = False
        if isinstance(subjects, list):
            for sub in subjects:
                if isinstance(sub, dict):
                    sub_digest = sub.get("digest", {})
                    if isinstance(sub_digest, dict) and sub_digest.get("sha256") == clean_expected:
                        digest_matched = True
                        break
        if not digest_matched:
            failures.append(f"Subject sha256 digest mismatch for expected sha256:{clean_expected}")

        predicate = statement.get("predicate", {}) if isinstance(statement.get("predicate"), dict) else {}
        build_def = predicate.get("buildDefinition", {}) if isinstance(predicate.get("buildDefinition"), dict) else {}
        run_details = predicate.get("runDetails", {}) if isinstance(predicate.get("runDetails"), dict) else {}

        builder_id = str(run_details.get("builder", {}).get("id", "")) if isinstance(run_details.get("builder"), dict) else ""
        if builder_id not in self.trusted_builders:
            failures.append(f"Untrusted SLSA builder identity: {builder_id or 'missing'}")

        oidc_issuer = str(run_details.get("metadata", {}).get("oidcIssuer", "")) if isinstance(run_details.get("metadata"), dict) else ""
        if oidc_issuer not in self.trusted_oidc_issuers:
            failures.append(f"Untrusted OIDC token issuer: {oidc_issuer or 'missing'}")

        ext_params = build_def.get("externalParameters", {}) if isinstance(build_def.get("externalParameters"), dict) else {}
        wf = ext_params.get("workflow", {}) if isinstance(ext_params.get("workflow"), dict) else {}
        source_repo = str(wf.get("repository", ""))
        if not any(source_repo.startswith(prefix) for prefix in self.allowed_source_prefixes):
            failures.append(f"Source repository outside trusted organization allowlist: {source_repo or 'missing'}")

        commit_sha = ""
        deps = build_def.get("resolvedDependencies", [])
        if isinstance(deps, list) and deps and isinstance(deps[0], dict):
            commit_sha = str(deps[0].get("digest", {}).get("gitCommit", "")) if isinstance(deps[0].get("digest"), dict) else ""
        if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
            failures.append(f"Invalid or unpinned source git commit SHA: {commit_sha or 'missing'}")

        verified = len(failures) == 0
        return ProvenanceVerificationResult(
            image_ref=image_ref,
            expected_digest=f"sha256:{clean_expected}",
            verified=verified,
            slsa_level=3 if verified else 0,
            builder_id=builder_id,
            source_repo=source_repo,
            commit_sha=commit_sha,
            oidc_issuer=oidc_issuer,
            failures=failures,
        )
