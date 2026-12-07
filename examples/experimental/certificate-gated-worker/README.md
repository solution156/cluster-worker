# Experimental certificate-gated worker — lab only

This is the QA entrypoint used to exercise the `CertificateGatedRuntime` in a
small isolated lab. It is **not** `cmd/worker`, the shipped release, a tested
installation manifest, or approval to process customer workloads. It hardcodes
the lab issuer `tenant-lab-ca` and `cluster.local`; those values must not be
assumed correct for another cluster. It expects a dedicated worker metadata
identity, namespaced Kubernetes access and explicit CA and token file paths.
Never place actual credentials in source or command lines.

The fixture creates or reads a Certificate before requesting a PostgreSQL
Cluster, and will not treat a pending or mismatched Certificate as ready. A
Certificate's Ready state does **not** prove a tenant account, SQL/TLS
connectivity, app-role least privilege, proof freshness on certificate renewal,
backup/restore, or operator compatibility. Those integrations and review remain
open. The main worker command is not wired to this fixture, and publishing this
file does not change the deployed image.

Build and test only in an isolated lab with the repository's pinned dependencies;
use synthetic data, strict TLS verification and scoped RBAC. Do not promote it to
production or infer DB-09 completion from a successful build.
