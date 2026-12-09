# CI/CD integration reference

## Pipeline contract

SAST + Trivy source → build candidate → Trivy image scan → patch → verify + smoke test → Harbor promote → SBOM → evidence → Cosign → DevGuard (optional).

| Pipeline | Tag | Push |
|---|---|---|
| Default branch / web / schedule / API / trigger | `<branch>-<short-sha>` | Yes; overwrite permitted |
| Git tag `vX.Y.Z` | `vX.Y.Z` | Yes; immutable release, signing required |
| Merge request / other branch | MR or branch test tag | No |

Candidate tag appends `-p<pipeline-id>`. `built-images.txt` and `build-info.json` pass build results to downstream jobs. `release/images.txt` contains promoted references with digests. `release/` includes SBOM, evidence, VEX (if supplied), provenance, SHA256SUMS and signing outputs. Preserve job dependency and artifact names.

## Fill these values before running

| Location / variable | Placeholder / purpose |
|---|---|
| `.gitlab-ci.yml`: `HARBOR_REGISTRY` | `push-registry.example.invalid` — destination Harbor host |
| `HARBOR_PROJECT` | `replace-me-project` — destination project |
| `PULL_REGISTRY` | `pull-registry.example.invalid` — source registry |
| `PYTHON_IMAGE`, `PYTHON_SLIM_IMAGE`, `TRIVY_IMAGE`, `COSIGN_IMAGE`, `OPENGREP_IMAGE`, `DEVGUARD_SCANNER_IMAGE` | Fully qualified tool image refs under `pull-registry.example.invalid/replace-me-tools/`; fill all refs, preserve/check versions and capabilities |
| `BUILD_PYTHON_IMAGE` | Defaults to `$PYTHON_IMAGE`; override to a verified image containing Docker CLI + Buildx if necessary |
| `DOCKER_HOST` | Example `tcp://docker:2375`; verify runner's actual daemon endpoint and access controls |
| `ci/images.txt` | Replace sample with actual `<image> <Dockerfile> <context>` rows; paths relative to repository root |
| `.gitlab-ci.yml`: `test:image.parallel.matrix` | Replace placeholder with real tests for all inventory entries; current test intentionally fails |
| `VERSION` | `0.0.0` — set actual project version |
| `sast/rule-sources.txt` | Replace placeholder Git URLs with approved mirrors or verified upstream sources; validate existing pinned refs and rule subdirectories |

## GitLab CI/CD Variables (set privately, not committed)

| Variable | Purpose |
|---|---|
| `HARBOR_USER`, `HARBOR_PASSWORD` | Destination registry robot account and secret; push, promote and tag cleanup permissions |
| `PULL_REGISTRY_USER`, `PULL_REGISTRY_PASSWORD` | Source registry auth, if required |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | Approved proxy and internal exclusions; no credential in repo |
| `HARBOR_CA_CERT` | CA PEM or File variable when required by tool images |
| `COSIGN_PRIVATE_KEY`, `COSIGN_PASSWORD`, `COSIGN_PUBLIC_KEY` | Signing material; private key and password protected; public key optional |
| `DEVGUARD_TOKEN` | Optional; activates DevGuard upload |
| `DEVGUARD_ASSET_NAME`, `DEVGUARD_API_URL`, `DEVGUARD_WEB_UI`, `DEVGUARD_CA_CERT` | Set target asset, API/UI URLs and CA privately if DevGuard is enabled |
| `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY` | Approved internal Trivy database mirrors if needed |
| `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL` | Approved pip mirror configuration if needed; do not commit credentials |

Use masked/protected variables where supported, with branch/tag protection compatible with the workflow. Verify GitLab runner image pull authentication separately; job-time registry login cannot authenticate pulling the job image before startup. Check variable precedence (project/group/instance variables may override YAML). Prefer TLS and trusted CA. Original code retains environment-controlled legacy TLS options; do not enable insecure settings just to make a job pass. Do not expose a Docker daemon to untrusted networks.

## Build and test behavior

The original Docker SDK builder is unchanged. The inherited `scripts/docker_build_workspace.py` adapter uses Docker CLI/Buildx for Dockerfiles with `RUN --mount`, then loads the image into the same daemon and delegates push to the original code. Otherwise it delegates build to the Docker SDK. Adapter currently requires Linux/amd64; do not assume other architectures work. The build job uses `BUILD_PYTHON_IMAGE`; when BuildKit is needed it must contain Docker CLI and Buildx and the daemon's default builder must work. Adapter selection is based on `RUN --mount`; other BuildKit-only syntax needs explicit compatibility review. Builds are sequential and keep existing timeouts. All tool and base image references and external package dependencies must be mirrored or reachable through an approved proxy.

`image_test.py` supports `TEST_CMD`, `TEST_PORT`, `TEST_HTTP_PATH`, `TEST_HEALTHCHECK`, `TEST_TIMEOUT`, `TEST_ENV`, `PROBE_IMAGE`, `TEST_HOST`, `TEST_IMAGES`. Review actual script semantics. Do not use no-op tests. The existing matrix disables healthcheck by default; select appropriate per-image real tests. Any services needed by startup checks must be arranged in the target repo. Auto-patch supports the OS/package managers implemented in `patch_images.py`; it does not rebuild vulnerable compiled application dependencies from source.

Quality gates remain as inherited: Trivy source gate CRITICAL; image gate CRITICAL with fix available; SAST severity empty (report only); patch enabled. VEX requires reviewed declarations. Cosign signing is offline with transparency log upload disabled; release tags require signing material. Non-release builds without signing keys retain evidence with a warning. DevGuard upload runs only if token exists. These are inherited settings, not a newly assessed DBaaS security policy.

## Validation boundary

This bundle has no real Dockerfiles or environment values and is intentionally not runnable as-is. Static checks only; no live CI lint, Docker builds, registry access, scans, promotion or signing were performed. Validate tool images and rule references in the target environment before using them. Public protocol identifiers used by executable code (for example the OpenVEX schema URL) and localhost probes are intentionally retained.
