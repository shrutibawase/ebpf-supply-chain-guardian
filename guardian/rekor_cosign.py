"""Sigstore Cosign Keyless OIDC & Rekor Merkle Transparency Log Verifier."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
import hashlib
import hmac
import json
import re
import time


DEFAULT_FULCIO_OIDC_ISSUER = "https://token.actions.githubusercontent.com"


@dataclass(frozen=True)
class RekorInclusionProof:
    """RFC 6962-style Rekor transparency log Merkle inclusion proof."""

    log_index: int
    tree_size: int
    root_hash: str
    hashes: Tuple[str, ...]
    checkpoint_origin: str = "rekor.sigstore.dev - 2605736670972794746"


@dataclass(frozen=True)
class CosignKeylessBundle:
    """Bundle binding a container digest to a Fulcio OIDC identity and Rekor log entry."""

    artifact_digest: str
    oidc_issuer: str
    subject_san: str
    github_workflow_ref: str
    bundle_signature: str
    rekor_uuid: str
    integrated_time: int
    inclusion_proof: RekorInclusionProof


@dataclass
class CosignVerificationResult:
    """Outcome of Sigstore Cosign keyless & Rekor Merkle inclusion checks."""

    image_ref: str
    verified: bool
    subject_san: str
    oidc_issuer: str
    rekor_log_index: int
    merkle_proof_valid: bool
    failures: List[str] = field(default_factory=list)


class SigstoreCosignRekorVerifier:
    """Generates and verifies Sigstore Cosign keyless bundles + Rekor Merkle inclusion proofs."""

    def __init__(
        self,
        fulcio_secret: bytes = b"guardian-fulcio-root-key-v1",
        trusted_oidc_issuers: Tuple[str, ...] = (DEFAULT_FULCIO_OIDC_ISSUER,),
        allowed_san_regex: str = r"^https://github\.com/shrutibawase/.+@refs/(heads/main|tags/v.+)$",
    ) -> None:
        self._fulcio_secret = fulcio_secret
        self.trusted_oidc_issuers = set(trusted_oidc_issuers)
        self.allowed_san_regex = allowed_san_regex

    @staticmethod
    def _leaf_hash(entry_payload: Dict[str, object]) -> str:
        raw = json.dumps(entry_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(b"\x00" + raw).hexdigest()

    @staticmethod
    def _node_hash(left_hex: str, right_hex: str) -> str:
        left = bytes.fromhex(left_hex)
        right = bytes.fromhex(right_hex)
        return hashlib.sha256(b"\x01" + left + right).hexdigest()

    def _compute_merkle_root(self, leaf_hex: str, log_index: int, sibling_hashes: Tuple[str, ...]) -> str:
        current = leaf_hex
        idx = log_index
        for sib in sibling_hashes:
            if idx % 2 == 0:
                current = self._node_hash(current, sib)
            else:
                current = self._node_hash(sib, current)
            idx //= 2
        return current

    def _sign_bundle(self, digest: str, issuer: str, san: str, workflow_ref: str, rekor_uuid: str) -> str:
        payload = f"{digest}|{issuer}|{san}|{workflow_ref}|{rekor_uuid}".encode("utf-8")
        return hmac.new(self._fulcio_secret, payload, hashlib.sha256).hexdigest()

    def sign_keyless_bundle(
        self,
        artifact_digest: str,
        subject_san: str,
        github_workflow_ref: str = ".github/workflows/release.yml",
        oidc_issuer: str = DEFAULT_FULCIO_OIDC_ISSUER,
        log_index: int = 42,
        tree_size: int = 64,
    ) -> CosignKeylessBundle:
        """Create a signed Cosign keyless bundle backed by a verifiable Rekor Merkle proof."""
        clean_digest = artifact_digest.replace("sha256:", "").lower()
        rekor_uuid = hashlib.sha256(f"{clean_digest}:{subject_san}:{log_index}".encode("utf-8")).hexdigest()[:32]
        sig = self._sign_bundle(clean_digest, oidc_issuer, subject_san, github_workflow_ref, rekor_uuid)

        entry_payload = {
            "artifact_digest": clean_digest,
            "oidc_issuer": oidc_issuer,
            "subject_san": subject_san,
            "rekor_uuid": rekor_uuid,
            "signature": sig,
        }
        leaf = self._leaf_hash(entry_payload)
        siblings = (
            hashlib.sha256(b"rekor-sibling-level-0").hexdigest(),
            hashlib.sha256(b"rekor-sibling-level-1").hexdigest(),
            hashlib.sha256(b"rekor-sibling-level-2").hexdigest(),
        )
        root_hash = self._compute_merkle_root(leaf, log_index, siblings)

        return CosignKeylessBundle(
            artifact_digest=f"sha256:{clean_digest}",
            oidc_issuer=oidc_issuer,
            subject_san=subject_san,
            github_workflow_ref=github_workflow_ref,
            bundle_signature=sig,
            rekor_uuid=rekor_uuid,
            integrated_time=int(time.time()),
            inclusion_proof=RekorInclusionProof(
                log_index=log_index,
                tree_size=tree_size,
                root_hash=root_hash,
                hashes=siblings,
            ),
        )

    def verify_bundle(
        self,
        image_ref: str,
        expected_sha256: str,
        bundle: CosignKeylessBundle,
    ) -> CosignVerificationResult:
        """Verify Fulcio OIDC SAN, artifact digest binding, signature, and Rekor Merkle proof."""
        failures: List[str] = []
        clean_expected = expected_sha256.replace("sha256:", "").lower()
        clean_bundle_digest = bundle.artifact_digest.replace("sha256:", "").lower()

        if clean_bundle_digest != clean_expected:
            failures.append(f"Cosign digest mismatch: bundle={clean_bundle_digest[:12]} expected={clean_expected[:12]}")

        if bundle.oidc_issuer not in self.trusted_oidc_issuers:
            failures.append(f"Untrusted Fulcio OIDC issuer: {bundle.oidc_issuer}")

        if not re.fullmatch(self.allowed_san_regex, bundle.subject_san):
            failures.append(f"Unauthorized OIDC Subject SAN: {bundle.subject_san}")

        expected_sig = self._sign_bundle(
            clean_bundle_digest,
            bundle.oidc_issuer,
            bundle.subject_san,
            bundle.github_workflow_ref,
            bundle.rekor_uuid,
        )
        if not hmac.compare_digest(bundle.bundle_signature, expected_sig):
            failures.append("Fulcio certificate signature verification failed")

        entry_payload = {
            "artifact_digest": clean_bundle_digest,
            "oidc_issuer": bundle.oidc_issuer,
            "subject_san": bundle.subject_san,
            "rekor_uuid": bundle.rekor_uuid,
            "signature": bundle.bundle_signature,
        }
        leaf = self._leaf_hash(entry_payload)
        computed_root = self._compute_merkle_root(
            leaf,
            bundle.inclusion_proof.log_index,
            bundle.inclusion_proof.hashes,
        )
        merkle_valid = hmac.compare_digest(computed_root, bundle.inclusion_proof.root_hash)
        if not merkle_valid:
            failures.append("Rekor Merkle tree inclusion proof verification failed")

        return CosignVerificationResult(
            image_ref=image_ref,
            verified=len(failures) == 0,
            subject_san=bundle.subject_san,
            oidc_issuer=bundle.oidc_issuer,
            rekor_log_index=bundle.inclusion_proof.log_index,
            merkle_proof_valid=merkle_valid,
            failures=failures,
        )
