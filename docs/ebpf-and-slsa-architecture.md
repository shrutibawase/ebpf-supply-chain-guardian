# eBPF Runtime Enforcement, CycloneDX SBOM & SLSA v1.0 Architecture

## Overview

**eBPF Supply Chain Guardian** unifies build-time cryptographic provenance, dependency vulnerability gating, Kubernetes admission control, and post-deployment kernel runtime protection.

## Control-Plane Layers

### 1. SLSA v1.0 Level 3 Provenance Verification (`guardian/slsa_verifier.py`)
- Enforces `https://in-toto.io/Statement/v1` statements with `https://slsa.dev/provenance/v1` predicates.
- Verifies canonical HMAC-SHA256 signatures via constant-time comparison (`hmac.compare_digest`).
- Validates trusted isolated builders (`slsa-github-generator`, Google Cloud Build), trusted OIDC issuers (`token.actions.githubusercontent.com`), organization-scoped source repositories, and immutable 40-character git commit SHAs.

### 2. CycloneDX SBOM CVE/KEV & License Policy (`guardian/sbom_analyzer.py`)
- Parses CycloneDX 1.5 JSON BOM components (`name`, `version`, `purl`, `licenses`, `SHA-256`).
- Cross-references packages against CVSS v3.1 scores, FIRST EPSS exploitability scores, and CISA Known Exploited Vulnerabilities (`is_kev=True`).
- Blocks active CISA KEV vulnerabilities, Critical CVSS (`> 8.9`), and forbidden copyleft licenses (`AGPL-3.0`, `GPL-3.0`).

### 3. Kubernetes AdmissionReview v1 Controller (`guardian/admission_webhook.py`)
- Rejects pods missing immutable `@sha256:<64-hex>` digests.
- Enforces CIS Kubernetes Pod hardening: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, and disabled `hostNetwork`/`hostPID`/`hostIPC`.
- Chains SLSA L3 provenance and CycloneDX SBOM checks before returning HTTP `200`/`403` `AdmissionReview` JSON.

### 4. eBPF Kernel Syscall Enforcer (`guardian/ebpf_policy.py`)
- Evaluates syscall events against ordered rules (`ALLOW`, `ALERT`, `SIGKILL`).
- Compiles `cilium.io/v1alpha1` `TracingPolicy` YAML manifests targeting `__x64_sys_*` kernel probes for Cilium Tetragon deployment.
