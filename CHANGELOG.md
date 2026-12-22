# Changelog

All notable releases of **eBPF Supply Chain Guardian** are documented in this file.

## [1.0.0] - 2026-12-22

### Added
- **eBPF Runtime Enforcement & Tetragon Compiler (`guardian/ebpf_policy.py`)**: Real-time Linux syscall policy evaluator (`ALLOW` / `ALERT` / `SIGKILL`) blocking `/etc/shadow` credential reads, `CAP_SYS_ADMIN` escapes, `ptrace` injection, `/tmp` binary execution, and reverse shells, plus `cilium.io/v1alpha1` `TracingPolicy` YAML generator.
- **CycloneDX 1.5 SBOM Analyzer (`guardian/sbom_analyzer.py`)**: Parses BOM components, computes composite risk scores across CVSS v3.1, FIRST EPSS, and CISA KEV advisories, and enforces restricted license rules.
- **SLSA v1.0 Level 3 Provenance Verifier (`guardian/slsa_verifier.py`)**: Generates and validates `https://in-toto.io/Statement/v1` + `https://slsa.dev/provenance/v1` HMAC-SHA256 envelopes with trusted builder, OIDC issuer, and 40-char commit SHA validation.
- **Kubernetes AdmissionReview v1 Controller (`guardian/admission_webhook.py`)**: Enforces immutable `@sha256` digests, CIS restricted Pod securityContext controls, SLSA L3 provenance, and SBOM policy gates.
- **Sigstore Cosign Keyless & Rekor Transparency (`guardian/rekor_cosign.py`, `guardian/kyverno_compiler.py`)**: Fulcio OIDC SAN verification, RFC 6962 Rekor Merkle inclusion proofs, and `kyverno.io/v1` `ClusterPolicy` YAML compiler.
- **Container Runtime Drift & Hash-Chained Ledger (`guardian/runtime_drift.py`, `guardian/guardian_orchestrator.py`)**: Detects writable `/tmp` binary drops, unapproved binaries, and ELF hash tampering into a SHA-256 hash-chained `SecurityIncidentLedger`.
- **Prometheus Exporter, Live HTTP Webhook & Packaging (`guardian/metrics_and_webhook_server.py`, `Dockerfile`, `deploy/`)**: Exposes `/healthz`, `/status`, `/metrics`, and `POST /validate` on `:9112` with non-root `USER 10001:10001` Docker image, Kubernetes Helm Chart (`ValidatingWebhookConfiguration`), Grafana dashboard, and `11/11` verified unit + live HTTP E2E tests.
