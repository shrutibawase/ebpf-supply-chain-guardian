from dataclasses import replace
import hashlib
import unittest

from cli import run_control_plane_demo
from guardian.kyverno_compiler import KyvernoClusterPolicyCompiler
from guardian.rekor_cosign import RekorInclusionProof, SigstoreCosignRekorVerifier
from guardian.runtime_drift import ContainerDriftDetector, ObservedProcess, SecurityIncidentLedger


class TestDay2ControlPlane(unittest.TestCase):
    def test_cosign_keyless_and_rekor_merkle_verification(self) -> None:
        verifier = SigstoreCosignRekorVerifier()
        digest = hashlib.sha256(b"signed-prod-image").hexdigest()
        bundle = verifier.sign_keyless_bundle(
            artifact_digest=digest,
            subject_san="https://github.com/shrutibawase/core-api/.github/workflows/release.yml@refs/tags/v1.0.0",
            log_index=29,
        )

        ok = verifier.verify_bundle("ghcr.io/shrutibawase/core-api", digest, bundle)
        self.assertTrue(ok.verified)
        self.assertTrue(ok.merkle_proof_valid)
        self.assertEqual(ok.rekor_log_index, 29)

        # Tampering with Merkle root hash must fail Rekor inclusion verification
        tampered_proof = RekorInclusionProof(
            log_index=bundle.inclusion_proof.log_index,
            tree_size=bundle.inclusion_proof.tree_size,
            root_hash="f" * 64,
            hashes=bundle.inclusion_proof.hashes,
        )
        tampered_bundle = replace(bundle, inclusion_proof=tampered_proof)
        bad_merkle = verifier.verify_bundle("ghcr.io/shrutibawase/core-api", digest, tampered_bundle)
        self.assertFalse(bad_merkle.verified)
        self.assertFalse(bad_merkle.merkle_proof_valid)

        # Unauthorized OIDC SAN identity must fail
        rogue_bundle = verifier.sign_keyless_bundle(
            artifact_digest=digest,
            subject_san="https://github.com/evil-fork/app/.github/workflows/ci.yml@refs/heads/main",
        )
        bad_san = verifier.verify_bundle("ghcr.io/shrutibawase/core-api", digest, rogue_bundle)
        self.assertFalse(bad_san.verified)

    def test_kyverno_cluster_policy_yaml_generation(self) -> None:
        compiler = KyvernoClusterPolicyCompiler()
        bundle = compiler.compile_bundle()
        self.assertIn("verify-cosign-keyless-slsa.yaml", bundle)
        self.assertIn("enforce-zero-trust-pod-hardening.yaml", bundle)

        verify_yaml = bundle["verify-cosign-keyless-slsa.yaml"]
        self.assertIn("apiVersion: kyverno.io/v1", verify_yaml)
        self.assertIn("kind: ClusterPolicy", verify_yaml)
        self.assertIn("verifyImages:", verify_yaml)
        self.assertIn("https://rekor.sigstore.dev", verify_yaml)

        harden_yaml = bundle["enforce-zero-trust-pod-hardening.yaml"]
        self.assertIn("runAsNonRoot: true", harden_yaml)
        self.assertIn("readOnlyRootFilesystem: true", harden_yaml)

    def test_container_drift_detector_and_tamper_evident_ledger(self) -> None:
        digest = hashlib.sha256(b"app-image").hexdigest()
        bin_hash = hashlib.sha256(b"clean-binary-elf").hexdigest()

        detector = ContainerDriftDetector()
        detector.register_baseline(digest, {"/app/service": bin_hash})

        clean_res = detector.inspect_process(
            ObservedProcess(
                pod_name="svc-0",
                namespace="prod",
                image_digest=digest,
                binary_path="/app/service",
                binary_sha256=bin_hash,
                pid=10,
            )
        )
        self.assertEqual(clean_res.drift_type, "CLEAN")
        self.assertEqual(clean_res.recommended_action, "ALLOW")

        hash_tamper = detector.inspect_process(
            ObservedProcess(
                pod_name="svc-0",
                namespace="prod",
                image_digest=digest,
                binary_path="/app/service",
                binary_sha256="a" * 64,
                pid=22,
            )
        )
        self.assertEqual(hash_tamper.drift_type, "HASH_MISMATCH")
        self.assertEqual(hash_tamper.severity, "CRITICAL")

        tmp_drop = detector.inspect_process(
            ObservedProcess(
                pod_name="svc-0",
                namespace="prod",
                image_digest=digest,
                binary_path="/tmp/xmrig",
                binary_sha256="b" * 64,
                pid=33,
            )
        )
        self.assertEqual(tmp_drop.drift_type, "WRITABLE_TMP_DROP")

        ledger = SecurityIncidentLedger()
        ledger.record("WORKLOAD_ADMISSION", "svc-0", "ALLOW", {"digest": digest})
        ledger.record("RUNTIME_DRIFT", "svc-0", "SIGKILL", {"binary": "/tmp/xmrig"})
        self.assertTrue(ledger.verify_chain())

        # Modifying any previous entry hash must break chain validation
        ledger.entries[0] = replace(ledger.entries[0], verdict="TAMPERED")
        self.assertFalse(ledger.verify_chain())

    def test_unified_control_plane_cli_pipeline(self) -> None:
        summary = run_control_plane_demo()
        self.assertTrue(summary["admission_allowed"])
        self.assertTrue(summary["cosign_verified"])
        self.assertEqual(summary["clean_process_verdict"], "ALLOW")
        self.assertEqual(summary["drift_process_verdict"], "SIGKILL_ENFORCED")
        self.assertEqual(summary["drift_type"], "WRITABLE_TMP_DROP")
        self.assertEqual(summary["exported_crd_count"], 3)
        self.assertGreaterEqual(summary["ledger_entries"], 3)
        self.assertTrue(summary["ledger_chain_valid"])


if __name__ == "__main__":
    unittest.main()
