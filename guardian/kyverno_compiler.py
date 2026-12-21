"""Kyverno v1 ClusterPolicy Generator for Cosign Keyless, Digest & CIS Pod Hardening."""

from typing import Dict


class KyvernoClusterPolicyCompiler:
    """Renders declarative kyverno.io/v1 ClusterPolicy YAML manifests."""

    def compile_verify_images_policy(
        self,
        name: str = "verify-cosign-keyless-slsa",
        image_pattern: str = "ghcr.io/shrutibawase/*",
        subject_regex: str = "^https://github.com/shrutibawase/.+@refs/(heads/main|tags/v.+)$",
        oidc_issuer: str = "https://token.actions.githubusercontent.com",
    ) -> str:
        """Render a Kyverno verifyImages ClusterPolicy enforcing Fulcio keyless OIDC + Rekor."""
        return (
            "apiVersion: kyverno.io/v1\n"
            "kind: ClusterPolicy\n"
            "metadata:\n"
            f"  name: {name}\n"
            "  annotations:\n"
            "    policies.kyverno.io/title: Verify Sigstore Cosign Keyless Signatures\n"
            "    policies.kyverno.io/category: Software Supply Chain Security\n"
            "spec:\n"
            "  validationFailureAction: Enforce\n"
            "  background: false\n"
            "  webhookTimeoutSeconds: 30\n"
            "  rules:\n"
            "    - name: verify-oidc-keyless-signature\n"
            "      match:\n"
            "        any:\n"
            "          - resources:\n"
            "              kinds:\n"
            "                - Pod\n"
            "      verifyImages:\n"
            f"        - imageReferences:\n"
            f"            - \"{image_pattern}\"\n"
            "          mutateDigest: true\n"
            "          verifyDigest: true\n"
            "          required: true\n"
            "          attestors:\n"
            "            - entries:\n"
            "                - keyless:\n"
            f"                    issuer: \"{oidc_issuer}\"\n"
            f"                    subjectRegExp: \"{subject_regex}\"\n"
            "                    rekor:\n"
            "                      url: https://rekor.sigstore.dev\n"
        )

    def compile_pod_hardening_policy(
        self,
        name: str = "enforce-zero-trust-pod-hardening",
        namespace_exclude: str = "kube-system",
    ) -> str:
        """Render a Kyverno ClusterPolicy blocking root, privilege escalation, and mutable tags."""
        return (
            "apiVersion: kyverno.io/v1\n"
            "kind: ClusterPolicy\n"
            "metadata:\n"
            f"  name: {name}\n"
            "  annotations:\n"
            "    policies.kyverno.io/title: Enforce Non-Root ReadOnly RootFS & Digest Pinning\n"
            "    policies.kyverno.io/category: Pod Security Standards (Restricted)\n"
            "spec:\n"
            "  validationFailureAction: Enforce\n"
            "  background: true\n"
            "  rules:\n"
            "    - name: require-restricted-container-security\n"
            "      match:\n"
            "        any:\n"
            "          - resources:\n"
            "              kinds:\n"
            "                - Pod\n"
            "      exclude:\n"
            "        any:\n"
            "          - resources:\n"
            "              namespaces:\n"
            f"                - {namespace_exclude}\n"
            "      validate:\n"
            "        message: \"Containers must run non-root, read-only rootfs, drop ALL capabilities, and forbid privilege escalation.\"\n"
            "        pattern:\n"
            "          spec:\n"
            "            =(hostNetwork): false\n"
            "            =(hostPID): false\n"
            "            =(hostIPC): false\n"
            "            containers:\n"
            "              - image: \"*@sha256:*\"\n"
            "                securityContext:\n"
            "                  runAsNonRoot: true\n"
            "                  allowPrivilegeEscalation: false\n"
            "                  readOnlyRootFilesystem: true\n"
            "                  capabilities:\n"
            "                    drop:\n"
            "                      - ALL\n"
        )

    def compile_bundle(self) -> Dict[str, str]:
        """Generate all Kyverno policies as a name-to-YAML bundle dictionary."""
        return {
            "verify-cosign-keyless-slsa.yaml": self.compile_verify_images_policy(),
            "enforce-zero-trust-pod-hardening.yaml": self.compile_pod_hardening_policy(),
        }
