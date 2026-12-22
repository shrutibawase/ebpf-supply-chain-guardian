import hashlib
import json
from pathlib import Path
import threading
import unittest
from urllib import error, request

from guardian.guardian_orchestrator import GuardianControlPlane
from guardian.metrics_and_webhook_server import create_guardian_server
from guardian.slsa_verifier import SLSAProvenanceVerifier


REPO_ROOT = Path(__file__).resolve().parent.parent


class TestE2EGuardianWebhookAndPackaging(unittest.TestCase):
    def test_live_http_endpoints_and_admission_webhook_validate(self) -> None:
        digest = hashlib.sha256(b"ghcr.io/shrutibawase/e2e-app:1.0.0").hexdigest()
        image_ref = f"ghcr.io/shrutibawase/e2e-app@sha256:{digest}"

        verifier = SLSAProvenanceVerifier()
        attestation = verifier.attest_artifact(
            image_name="ghcr.io/shrutibawase/e2e-app",
            sha256_digest=digest,
            source_repo="https://github.com/shrutibawase/e2e-app",
            commit_sha="e" * 40,
        )
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"name": "openssl", "version": "3.0.15", "licenses": [{"license": {"id": "Apache-2.0"}}]}
            ],
        }

        server = create_guardian_server(
            host="127.0.0.1",
            port=0,
            control_plane=GuardianControlPlane(),
            attestation_registry={digest: attestation},
            sbom_registry={digest: sbom},
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertTrue(health["ledger_chain_valid"])

            with request.urlopen(f"http://127.0.0.1:{port}/status", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                status = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(status["service"], "ebpf-supply-chain-guardian")

            # POST valid hardened AdmissionReview
            allow_payload = json.dumps(
                {
                    "apiVersion": "admission.k8s.io/v1",
                    "kind": "AdmissionReview",
                    "request": {
                        "uid": "e2e-allow-1",
                        "namespace": "prod",
                        "object": {
                            "metadata": {"name": "e2e-api"},
                            "spec": {
                                "securityContext": {"runAsNonRoot": True},
                                "containers": [
                                    {
                                        "name": "api",
                                        "image": image_ref,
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
            ).encode("utf-8")
            req_allow = request.Request(
                f"http://127.0.0.1:{port}/validate",
                data=allow_payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with request.urlopen(req_allow, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(body["response"]["allowed"])

            # POST vulnerable AdmissionReview (privileged + unpinned tag)
            deny_payload = json.dumps(
                {
                    "apiVersion": "admission.k8s.io/v1",
                    "kind": "AdmissionReview",
                    "request": {
                        "uid": "e2e-deny-2",
                        "namespace": "prod",
                        "object": {
                            "metadata": {"name": "rogue-pod"},
                            "spec": {
                                "containers": [
                                    {
                                        "name": "rogue",
                                        "image": "nginx:latest",
                                        "securityContext": {"privileged": True},
                                    }
                                ]
                            },
                        },
                    },
                }
            ).encode("utf-8")
            req_deny = request.Request(
                f"http://127.0.0.1:{port}/validate",
                data=deny_payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with request.urlopen(req_deny, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(body["response"]["allowed"])
                self.assertEqual(body["response"]["status"]["code"], 403)

            # Verify Prometheus /metrics output reflects recorded admissions & integrity
            with request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                metrics = resp.read().decode("utf-8")
                self.assertIn('guardian_admission_decisions_total{verdict="allow"} 1', metrics)
                self.assertIn('guardian_admission_decisions_total{verdict="deny"} 1', metrics)
                self.assertIn("guardian_ledger_chain_valid 1", metrics)

            # Verify malformed JSON returns 400
            bad_req = request.Request(
                f"http://127.0.0.1:{port}/validate",
                data=b"{not-valid-json",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(error.HTTPError) as ctx:
                request.urlopen(bad_req, timeout=3)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_dockerfile_helm_and_grafana_invariants(self) -> None:
        dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER 10001:10001", dockerfile_text)
        self.assertIn("EXPOSE 9112", dockerfile_text)
        self.assertIn("/healthz", dockerfile_text)

        webhook_tpl = (
            REPO_ROOT / "deploy" / "helm" / "ebpf-guardian" / "templates" / "validatingwebhookconfiguration.yaml"
        ).read_text(encoding="utf-8")
        self.assertIn("ValidatingWebhookConfiguration", webhook_tpl)
        self.assertIn("path: /validate", webhook_tpl)

        dashboard = json.loads(
            (REPO_ROOT / "deploy" / "grafana_guardian_dashboard.json").read_text(encoding="utf-8")
        )
        self.assertEqual(dashboard["uid"], "ebpf-supply-chain-guardian-v1")
        self.assertEqual(len(dashboard["panels"]), 5)


if __name__ == "__main__":
    unittest.main()
