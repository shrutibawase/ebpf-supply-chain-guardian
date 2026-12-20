"""Kubernetes Validating AdmissionReview v1 Controller for Supply-Chain & Pod Security."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import re

from guardian.sbom_analyzer import SBOMSupplyChainAnalyzer
from guardian.slsa_verifier import SLSAProvenanceVerifier


DIGEST_IMAGE_REGEX = re.compile(r"^.+@sha256:([0-9a-fA-F]{64})$")


@dataclass
class AdmissionDecision:
    """Detailed internal audit record for a Kubernetes AdmissionReview request."""

    uid: str
    namespace: str
    pod_name: str
    allowed: bool
    violations: List[str] = field(default_factory=list)


class SupplyChainAdmissionController:
    """Validates Pod AdmissionReview manifests against SLSA L3, SBOM, and CIS K8s hardening."""

    def __init__(
        self,
        slsa_verifier: Optional[SLSAProvenanceVerifier] = None,
        sbom_analyzer: Optional[SBOMSupplyChainAnalyzer] = None,
        enforce_slsa_and_sbom: bool = True,
    ) -> None:
        self.slsa_verifier = slsa_verifier or SLSAProvenanceVerifier()
        self.sbom_analyzer = sbom_analyzer or SBOMSupplyChainAnalyzer()
        self.enforce_slsa_and_sbom = enforce_slsa_and_sbom

    def _extract_sha256_digest(self, image: str) -> Optional[str]:
        match = DIGEST_IMAGE_REGEX.match(image.strip())
        return match.group(1).lower() if match else None

    def _validate_container_security(
        self,
        container: Dict[str, object],
        pod_run_as_non_root: bool,
    ) -> List[str]:
        name = str(container.get("name", "container"))
        sec = container.get("securityContext", {})
        if not isinstance(sec, dict):
            sec = {}

        violations: List[str] = []
        if sec.get("privileged") is True:
            violations.append(f"container '{name}': privileged=true is strictly forbidden")

        run_as_non_root = sec.get("runAsNonRoot")
        effective_non_root = run_as_non_root if run_as_non_root is not None else pod_run_as_non_root
        if effective_non_root is not True:
            violations.append(f"container '{name}': runAsNonRoot=true is required")

        if sec.get("allowPrivilegeEscalation") is not False:
            violations.append(f"container '{name}': allowPrivilegeEscalation=false is required")

        if sec.get("readOnlyRootFilesystem") is not True:
            violations.append(f"container '{name}': readOnlyRootFilesystem=true is required")

        caps = sec.get("capabilities", {})
        dropped = caps.get("drop", []) if isinstance(caps, dict) else []
        if not isinstance(dropped, list) or "ALL" not in [str(c).upper() for c in dropped]:
            violations.append(f"container '{name}': capabilities.drop must include 'ALL'")

        return violations

    def evaluate_admission_review(
        self,
        admission_review: Dict[str, object],
        attestation_registry: Optional[Dict[str, Dict[str, object]]] = None,
        sbom_registry: Optional[Dict[str, Dict[str, object]]] = None,
    ) -> Dict[str, object]:
        """Evaluate an admission.k8s.io/v1 AdmissionReview request and return response payload."""
        request = admission_review.get("request", {})
        if not isinstance(request, dict):
            raise ValueError("Invalid AdmissionReview: missing 'request' dictionary")

        uid = str(request.get("uid", "unknown-uid"))
        namespace = str(request.get("namespace", "default"))
        pod_obj = request.get("object", {})
        if not isinstance(pod_obj, dict):
            raise ValueError("Invalid AdmissionReview: missing Pod 'object'")

        meta = pod_obj.get("metadata", {})
        pod_name = str(meta.get("name", "unnamed-pod")) if isinstance(meta, dict) else "unnamed-pod"
        spec = pod_obj.get("spec", {})
        if not isinstance(spec, dict):
            raise ValueError("Invalid Pod object: missing 'spec'")

        violations: List[str] = []
        if spec.get("hostNetwork") is True or spec.get("hostPID") is True or spec.get("hostIPC") is True:
            violations.append("pod spec: hostNetwork, hostPID, and hostIPC must be disabled")

        pod_sec = spec.get("securityContext", {})
        pod_non_root = isinstance(pod_sec, dict) and pod_sec.get("runAsNonRoot") is True

        all_containers: List[Dict[str, object]] = []
        for field_name in ("initContainers", "containers"):
            clist = spec.get(field_name, [])
            if isinstance(clist, list):
                all_containers.extend(c for c in clist if isinstance(c, dict))

        if not all_containers:
            violations.append("pod spec: at least one container is required")

        attestations = attestation_registry or {}
        sboms = sbom_registry or {}

        for container in all_containers:
            cname = str(container.get("name", "container"))
            image = str(container.get("image", ""))
            violations.extend(self._validate_container_security(container, pod_non_root))

            digest = self._extract_sha256_digest(image)
            if not digest:
                violations.append(
                    f"container '{cname}': image '{image}' must be pinned to an immutable @sha256:<64-hex> digest"
                )
                continue

            if self.enforce_slsa_and_sbom:
                envelope = attestations.get(digest)
                if not envelope:
                    violations.append(
                        f"container '{cname}': missing SLSA v1 provenance attestation for sha256:{digest[:12]}"
                    )
                else:
                    slsa_res = self.slsa_verifier.verify_attestation(image, digest, envelope)
                    if not slsa_res.verified:
                        violations.extend(
                            f"container '{cname}' SLSA failure: {err}" for err in slsa_res.failures
                        )

                sbom = sboms.get(digest)
                if not sbom:
                    violations.append(
                        f"container '{cname}': missing CycloneDX SBOM attestation for sha256:{digest[:12]}"
                    )
                else:
                    sbom_report = self.sbom_analyzer.analyze(sbom, image_ref=image)
                    if sbom_report.status == "BLOCK":
                        violations.extend(
                            f"container '{cname}' SBOM gate blocked: {reason}"
                            for reason in sbom_report.block_reasons
                        )

        allowed = len(violations) == 0
        response_payload: Dict[str, object] = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "response": {
                "uid": uid,
                "allowed": allowed,
                "status": {
                    "code": 200 if allowed else 403,
                    "message": (
                        f"Pod '{namespace}/{pod_name}' passed SLSA L3, CycloneDX SBOM, and CIS runtime checks"
                        if allowed
                        else f"Admission denied ({len(violations)} violations): " + "; ".join(violations)
                    ),
                },
            },
        }
        return response_payload
