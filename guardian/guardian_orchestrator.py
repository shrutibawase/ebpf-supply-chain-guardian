"""Unified Zero-Trust Supply-Chain & eBPF Runtime Security Control Plane."""

from typing import Dict, List, Optional

from guardian.admission_webhook import SupplyChainAdmissionController
from guardian.ebpf_policy import (
    EBPFRuntimeEnforcer,
    RuntimeSyscallEvent,
    TetragonPolicyCompiler,
    default_ebpf_rules,
)
from guardian.kyverno_compiler import KyvernoClusterPolicyCompiler
from guardian.rekor_cosign import CosignKeylessBundle, SigstoreCosignRekorVerifier
from guardian.runtime_drift import ContainerDriftDetector, ObservedProcess, SecurityIncidentLedger
from guardian.sbom_analyzer import SBOMSupplyChainAnalyzer
from guardian.slsa_verifier import SLSAProvenanceVerifier


class GuardianControlPlane:
    """Orchestrates pre-admission cryptographic verification and post-deployment eBPF/drift defense."""

    def __init__(
        self,
        cosign_verifier: Optional[SigstoreCosignRekorVerifier] = None,
        slsa_verifier: Optional[SLSAProvenanceVerifier] = None,
        sbom_analyzer: Optional[SBOMSupplyChainAnalyzer] = None,
        ebpf_enforcer: Optional[EBPFRuntimeEnforcer] = None,
        drift_detector: Optional[ContainerDriftDetector] = None,
        ledger: Optional[SecurityIncidentLedger] = None,
    ) -> None:
        self.cosign_verifier = cosign_verifier or SigstoreCosignRekorVerifier()
        self.slsa_verifier = slsa_verifier or SLSAProvenanceVerifier()
        self.sbom_analyzer = sbom_analyzer or SBOMSupplyChainAnalyzer()
        self.admission = SupplyChainAdmissionController(
            slsa_verifier=self.slsa_verifier,
            sbom_analyzer=self.sbom_analyzer,
        )
        self.ebpf_enforcer = ebpf_enforcer or EBPFRuntimeEnforcer()
        self.drift_detector = drift_detector or ContainerDriftDetector()
        self.kyverno_compiler = KyvernoClusterPolicyCompiler()
        self.tetragon_compiler = TetragonPolicyCompiler()
        self.ledger = ledger or SecurityIncidentLedger()

    def admit_workload(
        self,
        admission_review: Dict[str, object],
        image_ref: str,
        image_digest: str,
        cosign_bundle: Optional[CosignKeylessBundle],
        slsa_attestation: Optional[Dict[str, object]],
        sbom_document: Optional[Dict[str, object]],
    ) -> Dict[str, object]:
        """Execute combined Cosign/Rekor, SLSA L3, CycloneDX SBOM, and K8s AdmissionReview gates."""
        clean_digest = image_digest.replace("sha256:", "").lower()
        cosign_failures: List[str] = []
        cosign_verified = False
        rekor_index = -1

        if cosign_bundle is None:
            cosign_failures.append("Missing Sigstore Cosign keyless OIDC bundle")
        else:
            cosign_res = self.cosign_verifier.verify_bundle(image_ref, clean_digest, cosign_bundle)
            cosign_verified = cosign_res.verified
            rekor_index = cosign_res.rekor_log_index
            cosign_failures.extend(cosign_res.failures)

        attestation_reg = {clean_digest: slsa_attestation} if slsa_attestation else {}
        sbom_reg = {clean_digest: sbom_document} if sbom_document else {}
        admission_resp = self.admission.evaluate_admission_review(
            admission_review,
            attestation_registry=attestation_reg,
            sbom_registry=sbom_reg,
        )
        k8s_allowed = bool(admission_resp["response"]["allowed"])
        overall_allowed = cosign_verified and k8s_allowed

        status_msg = str(admission_resp["response"]["status"]["message"])
        if cosign_failures:
            status_msg = f"{status_msg}; Cosign/Rekor: {'; '.join(cosign_failures)}"

        self.ledger.record(
            event_type="WORKLOAD_ADMISSION",
            actor=image_ref,
            verdict="ALLOW" if overall_allowed else "DENY",
            details={
                "cosign_verified": cosign_verified,
                "rekor_log_index": rekor_index,
                "k8s_allowed": k8s_allowed,
                "digest": clean_digest,
            },
        )

        return {
            "allowed": overall_allowed,
            "cosign_verified": cosign_verified,
            "rekor_log_index": rekor_index,
            "admission_review": admission_resp,
            "summary": status_msg,
        }

    def inspect_runtime_telemetry(
        self,
        process: ObservedProcess,
        syscall_event: Optional[RuntimeSyscallEvent] = None,
    ) -> Dict[str, object]:
        """Inspect a live process execution for container drift and correlated eBPF syscall violation."""
        drift = self.drift_detector.inspect_process(process)
        ebpf_verdict = self.ebpf_enforcer.evaluate(syscall_event) if syscall_event else None

        action = drift.recommended_action
        if ebpf_verdict and ebpf_verdict.action == "SIGKILL":
            action = "SIGKILL_ENFORCED"

        self.ledger.record(
            event_type="RUNTIME_SECURITY_CHECK",
            actor=f"{process.namespace}/{process.pod_name}",
            verdict=action,
            details={
                "binary": process.binary_path,
                "drift_type": drift.drift_type,
                "ebpf_action": ebpf_verdict.action if ebpf_verdict else "NONE",
            },
        )

        return {
            "pod": f"{process.namespace}/{process.pod_name}",
            "drift_type": drift.drift_type,
            "drift_severity": drift.severity,
            "ebpf_action": ebpf_verdict.action if ebpf_verdict else None,
            "final_action": action,
            "detail": drift.detail,
        }

    def export_policy_manifests(self) -> Dict[str, str]:
        """Compile Kyverno ClusterPolicies and Cilium Tetragon TracingPolicy YAML manifests."""
        bundle = self.kyverno_compiler.compile_bundle()
        bundle["tetragon-shadow-cred-guard.yaml"] = self.tetragon_compiler.compile_tracing_policy(
            "block-shadow-credential-read",
            default_ebpf_rules()[0],
            namespace_selector="prod",
        )
        return bundle
