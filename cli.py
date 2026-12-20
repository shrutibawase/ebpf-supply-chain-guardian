"""CLI Entrypoint for eBPF Runtime Security, CycloneDX SBOM, SLSA L3 & Admission Guardian."""

import argparse
import hashlib
import json
from typing import Dict

from guardian.admission_webhook import SupplyChainAdmissionController
from guardian.ebpf_policy import (
    EBPFRuntimeEnforcer,
    RuntimeSyscallEvent,
    TetragonPolicyCompiler,
    default_ebpf_rules,
)
from guardian.sbom_analyzer import SBOMSupplyChainAnalyzer
from guardian.slsa_verifier import SLSAProvenanceVerifier

try:
    from rich.console import Console
    from rich.table import Table
    _HAS_RICH = True
except ImportError:  # pragma: no cover
    _HAS_RICH = False


def run_guardian_verification_demo() -> Dict[str, object]:
    """Execute end-to-end eBPF runtime, SBOM CVE, SLSA v1 provenance, and K8s admission checks."""
    # 1. eBPF Kernel Runtime Policy Enforcement
    enforcer = EBPFRuntimeEnforcer()
    events = [
        RuntimeSyscallEvent(
            event_id="evt-001",
            namespace="payments",
            pod_name="checkout-api-7f9b",
            binary="/usr/local/bin/checkout-server",
            syscall="openat",
            args=("/etc/ssl/certs/ca-certificates.crt",),
            uid=10001,
        ),
        RuntimeSyscallEvent(
            event_id="evt-002",
            namespace="payments",
            pod_name="checkout-api-bad",
            binary="/bin/sh",
            syscall="openat",
            args=("/etc/shadow",),
            uid=0,
        ),
        RuntimeSyscallEvent(
            event_id="evt-003",
            namespace="worker",
            pod_name="batch-runner-bad",
            binary="/tmp/xmrig",
            syscall="execve",
            args=("/tmp/xmrig", "--donate-level=1"),
            uid=10001,
        ),
    ]
    ebpf_summary = enforcer.evaluate_stream(events)
    tetragon_yaml = TetragonPolicyCompiler().compile_tracing_policy(
        "block-shadow-credential-read",
        default_ebpf_rules()[0],
        namespace_selector="prod",
    )

    # 2. Trusted Workload Image + Clean SBOM + SLSA L3 Attestation
    clean_digest = hashlib.sha256(b"ghcr.io/shrutibawase/checkout-api:1.4.2").hexdigest()
    clean_image = f"ghcr.io/shrutibawase/checkout-api@sha256:{clean_digest}"
    slsa_verifier = SLSAProvenanceVerifier()
    clean_attestation = slsa_verifier.attest_artifact(
        image_name="ghcr.io/shrutibawase/checkout-api",
        sha256_digest=clean_digest,
        source_repo="https://github.com/shrutibawase/payments-core",
        commit_sha="a" * 40,
    )
    clean_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"name": clean_image}},
        "components": [
            {
                "name": "openssl",
                "version": "3.0.15",
                "purl": "pkg:deb/debian/openssl@3.0.15",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            {
                "name": "setuptools",
                "version": "70.0.0",
                "purl": "pkg:pypi/setuptools@70.0.0",
                "licenses": [{"license": {"id": "MIT"}}],
            },
        ],
    }

    # 3. Vulnerable KEV Image (blocked by SBOM / Admission)
    bad_digest = hashlib.sha256(b"docker.io/untrusted/legacy-app:latest").hexdigest()
    bad_image = f"docker.io/untrusted/legacy-app@sha256:{bad_digest}"
    bad_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"name": bad_image}},
        "components": [
            {
                "name": "xz-utils",
                "version": "5.6.1",
                "purl": "pkg:deb/debian/xz-utils@5.6.1",
                "licenses": [{"license": {"id": "GPL-3.0-only"}}],
            }
        ],
    }

    sbom_analyzer = SBOMSupplyChainAnalyzer()
    clean_sbom_report = sbom_analyzer.analyze(clean_sbom, image_ref=clean_image)
    bad_sbom_report = sbom_analyzer.analyze(bad_sbom, image_ref=bad_image)
    slsa_check = slsa_verifier.verify_attestation(clean_image, clean_digest, clean_attestation)

    # 4. Kubernetes AdmissionReview v1 Gate
    admission = SupplyChainAdmissionController(
        slsa_verifier=slsa_verifier,
        sbom_analyzer=sbom_analyzer,
    )
    allowed_review = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "adm-req-allow-001",
            "namespace": "prod",
            "object": {
                "metadata": {"name": "checkout-api-v1"},
                "spec": {
                    "hostNetwork": False,
                    "securityContext": {"runAsNonRoot": True},
                    "containers": [
                        {
                            "name": "checkout-api",
                            "image": clean_image,
                            "securityContext": {
                                "runAsNonRoot": True,
                                "privileged": False,
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }
                    ],
                },
            },
        },
    }
    denied_review = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "adm-req-deny-002",
            "namespace": "prod",
            "object": {
                "metadata": {"name": "legacy-rogue-pod"},
                "spec": {
                    "containers": [
                        {
                            "name": "legacy",
                            "image": bad_image,
                            "securityContext": {"privileged": True},
                        }
                    ]
                },
            },
        },
    }

    allow_res = admission.evaluate_admission_review(
        allowed_review,
        attestation_registry={clean_digest: clean_attestation},
        sbom_registry={clean_digest: clean_sbom},
    )
    deny_res = admission.evaluate_admission_review(
        denied_review,
        attestation_registry={},
        sbom_registry={bad_digest: bad_sbom},
    )

    return {
        "ebpf_runtime": {
            "total_events": ebpf_summary["total_events"],
            "counts": ebpf_summary["counts"],
            "blocked_pods": ebpf_summary["blocked_pods"],
            "tetragon_crd_lines": len(tetragon_yaml.splitlines()),
        },
        "sbom_gates": {
            "clean_image": {
                "status": clean_sbom_report.status,
                "risk_score": clean_sbom_report.risk_score,
            },
            "compromised_image": {
                "status": bad_sbom_report.status,
                "risk_score": bad_sbom_report.risk_score,
                "findings": [f.cve_id for f in bad_sbom_report.findings],
            },
        },
        "slsa_provenance": {
            "verified": slsa_check.verified,
            "slsa_level": slsa_check.slsa_level,
            "builder_id": slsa_check.builder_id,
        },
        "kubernetes_admission": {
            "hardened_pod_allowed": allow_res["response"]["allowed"],
            "vulnerable_pod_allowed": deny_res["response"]["allowed"],
            "deny_reason": deny_res["response"]["status"]["message"],
        },
    }


def _print_human_summary(result: Dict[str, object]) -> None:
    if _HAS_RICH:
        console = Console()
        table = Table(title="eBPF Supply Chain Guardian — Security Verification Report")
        table.add_column("Control Plane Layer", style="cyan")
        table.add_column("Status", style="green")
        table.add_column("Details", style="white")

        ebpf = result["ebpf_runtime"]
        sbom = result["sbom_gates"]
        slsa = result["slsa_provenance"]
        adm = result["kubernetes_admission"]

        table.add_row(
            "eBPF Kernel Runtime",
            f"SIGKILL={ebpf['counts']['SIGKILL']} ALLOW={ebpf['counts']['ALLOW']}",
            f"Blocked pods: {', '.join(ebpf['blocked_pods'])}",
        )
        table.add_row(
            "CycloneDX SBOM Gate",
            f"Clean={sbom['clean_image']['status']} / Rogue={sbom['compromised_image']['status']}",
            f"Blocked CVEs: {', '.join(sbom['compromised_image']['findings'])}",
        )
        table.add_row(
            "SLSA v1.0 Provenance",
            f"SLSA Level {slsa['slsa_level']}",
            f"Verified={slsa['verified']}",
        )
        table.add_row(
            "K8s AdmissionReview v1",
            f"Clean={adm['hardened_pod_allowed']} / Rogue={adm['vulnerable_pod_allowed']}",
            "Immutable @sha256 + non-root + KEV gate enforced",
        )
        console.print(table)
    else:
        print(json.dumps(result, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="eBPF Runtime Security & Software Supply Chain Guardian CLI"
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON verification output")
    args = parser.parse_args()

    result = run_guardian_verification_demo()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_human_summary(result)


if __name__ == "__main__":
    main()
