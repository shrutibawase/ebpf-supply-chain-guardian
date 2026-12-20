import copy
import hashlib
import unittest

from cli import run_guardian_verification_demo
from guardian.admission_webhook import SupplyChainAdmissionController
from guardian.ebpf_policy import (
    EBPFRuntimeEnforcer,
    RuntimeSyscallEvent,
    TetragonPolicyCompiler,
    default_ebpf_rules,
)
from guardian.sbom_analyzer import SBOMSupplyChainAnalyzer
from guardian.slsa_verifier import SLSAProvenanceVerifier


class TestEBPFSupplyChainGuardian(unittest.TestCase):
    def test_ebpf_runtime_enforcement_blocks_threats_and_allows_normal_calls(self) -> None:
        enforcer = EBPFRuntimeEnforcer()

        safe_evt = RuntimeSyscallEvent(
            event_id="e1",
            namespace="prod",
            pod_name="api-0",
            binary="/app/server",
            syscall="openat",
            args=("/app/config.json",),
            uid=10001,
        )
        self.assertEqual(enforcer.evaluate(safe_evt).action, "ALLOW")

        shadow_evt = RuntimeSyscallEvent(
            event_id="e2",
            namespace="prod",
            pod_name="api-1",
            binary="/bin/cat",
            syscall="openat",
            args=("/etc/shadow",),
            uid=10001,
        )
        v_shadow = enforcer.evaluate(shadow_evt)
        self.assertEqual(v_shadow.action, "SIGKILL")
        self.assertIn("EBPF-001-SHADOW-CRED-READ", v_shadow.matched_rules)

        escape_evt = RuntimeSyscallEvent(
            event_id="e3",
            namespace="prod",
            pod_name="api-2",
            binary="/usr/bin/nsenter",
            syscall="mount",
            capabilities=("CAP_SYS_ADMIN",),
            uid=0,
        )
        self.assertEqual(enforcer.evaluate(escape_evt).action, "SIGKILL")

        tmp_exec = RuntimeSyscallEvent(
            event_id="e4",
            namespace="prod",
            pod_name="api-3",
            binary="/tmp/payload",
            syscall="execve",
            args=("/tmp/payload",),
            uid=10001,
        )
        self.assertEqual(enforcer.evaluate(tmp_exec).action, "SIGKILL")

        rev_shell = RuntimeSyscallEvent(
            event_id="e5",
            namespace="prod",
            pod_name="api-4",
            binary="/bin/bash",
            syscall="connect",
            destination_port=4444,
            uid=10001,
        )
        self.assertEqual(enforcer.evaluate(rev_shell).action, "SIGKILL")

        root_shell = RuntimeSyscallEvent(
            event_id="e6",
            namespace="prod",
            pod_name="api-5",
            binary="/bin/sh",
            syscall="execve",
            args=("/bin/sh",),
            uid=0,
        )
        self.assertEqual(enforcer.evaluate(root_shell).action, "ALERT")

    def test_tetragon_tracing_policy_compilation(self) -> None:
        yaml_doc = TetragonPolicyCompiler().compile_tracing_policy(
            "block-shadow-read",
            default_ebpf_rules()[0],
            namespace_selector="prod",
        )
        self.assertIn("apiVersion: cilium.io/v1alpha1", yaml_doc)
        self.assertIn("kind: TracingPolicy", yaml_doc)
        self.assertIn('call: "__x64_sys_openat"', yaml_doc)
        self.assertIn("action: Sigkill", yaml_doc)

    def test_sbom_analyzer_clean_warn_and_block(self) -> None:
        analyzer = SBOMSupplyChainAnalyzer()

        clean = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"name": "openssl", "version": "3.0.15", "licenses": [{"license": {"id": "Apache-2.0"}}]}
            ],
        }
        r_clean = analyzer.analyze(clean, image_ref="ghcr.io/org/app:1.0.0")
        self.assertEqual(r_clean.status, "PASS")
        self.assertEqual(r_clean.risk_score, 0.0)

        warn_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"name": "setuptools", "version": "69.5.1", "licenses": [{"license": {"id": "MIT"}}]}
            ],
        }
        r_warn = analyzer.analyze(warn_sbom, image_ref="ghcr.io/org/warn:1.0.0")
        self.assertEqual(r_warn.status, "WARN")
        self.assertEqual(r_warn.findings[0].cve_id, "CVE-2024-6345")

        block_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"name": "xz-utils", "version": "5.6.1", "licenses": [{"license": {"id": "AGPL-3.0"}}]}
            ],
        }
        r_block = analyzer.analyze(block_sbom, image_ref="ghcr.io/org/bad:1.0.0")
        self.assertEqual(r_block.status, "BLOCK")
        self.assertGreaterEqual(len(r_block.block_reasons), 2)
        self.assertEqual(len(r_block.blocked_licenses), 1)

    def test_slsa_v1_attestation_verification_and_tamper_detection(self) -> None:
        verifier = SLSAProvenanceVerifier()
        digest = hashlib.sha256(b"trusted-binary").hexdigest()
        envelope = verifier.attest_artifact(
            image_name="ghcr.io/shrutibawase/service",
            sha256_digest=digest,
            source_repo="https://github.com/shrutibawase/service",
            commit_sha="b" * 40,
        )

        ok = verifier.verify_attestation("ghcr.io/shrutibawase/service", digest, envelope)
        self.assertTrue(ok.verified)
        self.assertEqual(ok.slsa_level, 3)

        # Tampering with statement must invalidate HMAC DSSE signature
        tampered = copy.deepcopy(envelope)
        tampered["statement"]["subject"][0]["digest"]["sha256"] = "0" * 64
        bad_tamper = verifier.verify_attestation("ghcr.io/shrutibawase/service", "0" * 64, tampered)
        self.assertFalse(bad_tamper.verified)
        self.assertEqual(bad_tamper.slsa_level, 0)

        # Untrusted builder rejection
        untrusted = verifier.attest_artifact(
            image_name="ghcr.io/shrutibawase/service",
            sha256_digest=digest,
            source_repo="https://github.com/shrutibawase/service",
            commit_sha="b" * 40,
            builder_id="https://untrusted.ci.example.com/runner",
        )
        bad_builder = verifier.verify_attestation("ghcr.io/shrutibawase/service", digest, untrusted)
        self.assertFalse(bad_builder.verified)

    def test_admission_controller_and_cli_demo_pipeline(self) -> None:
        summary = run_guardian_verification_demo()
        self.assertEqual(summary["ebpf_runtime"]["counts"]["SIGKILL"], 2)
        self.assertEqual(summary["ebpf_runtime"]["counts"]["ALLOW"], 1)
        self.assertEqual(summary["sbom_gates"]["clean_image"]["status"], "PASS")
        self.assertEqual(summary["sbom_gates"]["compromised_image"]["status"], "BLOCK")
        self.assertTrue(summary["slsa_provenance"]["verified"])
        self.assertTrue(summary["kubernetes_admission"]["hardened_pod_allowed"])
        self.assertFalse(summary["kubernetes_admission"]["vulnerable_pod_allowed"])

        # Mutable tag without digest must be rejected cleanly
        controller = SupplyChainAdmissionController()
        mutable_review = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "req-mutable-01",
                "namespace": "prod",
                "object": {
                    "metadata": {"name": "mutable-pod"},
                    "spec": {
                        "containers": [
                            {
                                "name": "app",
                                "image": "nginx:latest",
                                "securityContext": {
                                    "runAsNonRoot": True,
                                    "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                            }
                        ]
                    },
                },
            },
        }
        res = controller.evaluate_admission_review(mutable_review)
        self.assertFalse(res["response"]["allowed"])
        self.assertEqual(res["response"]["status"]["code"], 403)


if __name__ == "__main__":
    unittest.main()
