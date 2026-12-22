# Security Policy & Supply-Chain Threat Model

## Cryptographic & Runtime Trust Boundaries

| Attack Surface | Defensive Control |
|---|---|
| Unsigned or forked CI container builds | Keyless OIDC Fulcio Subject SAN regex + SLSA v1.0 trusted builder + 40-char commit SHA pinning |
| Mutable container image tag substitution (`:latest`) | Admission controller enforces immutable `@sha256:<64-hex>` digest pinning |
| Compromised transitive OS/runtime dependencies | CycloneDX 1.5 SBOM gate blocks CISA KEV active exploits, CVSS `> 8.9`, and copyleft license drift |
| Container escape & post-deploy binary drops | eBPF syscall `SIGKILL` rules (`openat`, `mount`, `ptrace`, `execve`, `connect`) + `ContainerDriftDetector` |
| Audit log tampering during cluster incidents | Append-only SHA-256 hash-chained `SecurityIncidentLedger` verified continuously on `/healthz` & `/metrics` |

## Reporting a Vulnerability

Please report suspected vulnerabilities privately to **Shruti Bawase** (`shrutibawase01@gmail.com`) rather than opening public GitHub issues with exploit payloads.
