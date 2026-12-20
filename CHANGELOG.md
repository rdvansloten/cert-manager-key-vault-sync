# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v1.6.3] - 2026-12-20

### Updated

- `cryptography==51.0.1` from `cryptography==50.0.2`
- `msal==1.40.0` from `msal==1.39.0`

## [v1.6.2] - 2026-12-20

### Updated

- `cython==3.3.1` from `cython==3.3.0`
- `certifi==2026.11.20` from `certifi==2026.10.23`
- `kubernetes==37.0.3` from `kubernetes==37.0.1`
- `pydantic==2.14.4` from `pydantic==2.14.1`
- `pydantic-core==2.50.5` from `pydantic-core==2.50.1`
- `python-dateutil==4.0.0` from `python-dateutil==3.0.0`
- `pyyaml==6.0.4` from `pyyaml==6.0.3`
- `typing-inspection==0.4.5` from `typing-inspection==0.4.4`
- `tzdata==2026.6` from `tzdata==2026.5`

## [v1.6.1] - 2026-12-20

### Updated

- `azure-identity==1.27.1` from `azure-identity==1.26.0`
- `azure-keyvault-certificates==4.12.0` from `azure-keyvault-certificates==4.11.3`
- `prometheus-client==0.27.0` from `prometheus-client==0.26.0`

## [v1.6.0-r1] - 2026-12-20

### Security

- `busybox=1.38.0-r13` from `busybox=1.38.0-r9` (arm64)
- `busybox-binsh=1.38.0-r13` from `busybox-binsh=1.38.0-r9` (arm64)
- `ssl_client=1.38.0-r13` from `ssl_client=1.38.0-r9` (arm64)
- `sqlite-libs=3.54.1-r1` from `sqlite-libs=3.54.1-r0` (arm64)

## [v1.6.0] - 2026-12-20

### Updated

- Dependency updates by Renovate

## [v1.5.2] - 2026-11-08

### Updated

- `oauthlib==4.0.1` from `oauthlib==4.0.0`

## [v1.5.1] - 2026-10-25

### Updated

- `multidict==7.2.1` from `multidict==7.1.0`

## [v1.5.0] - 2026-10-25

### Changed

- Certificates are read and converted to PFX in memory with the `cryptography` package instead of the `openssl` command, so private keys are no longer written to disk
- The image no longer contains any Alpine packages
- The pod runs as a non-root user with a read-only filesystem, no Linux capabilities and the default seccomp profile

### Fixed

- The app reported its version as v1.4.0 since v1.4.1, so the version check always said a newer version was available

### Added

- The end-to-end test checks that Key Vault serves each synced certificate with the original key, certificate and CA chain
- The end-to-end test also upgrades from the previous release and checks that no certificate is imported again

## [v1.4.3] - 2026-10-25

### Added

- GitHub Releases are created automatically when a new version is published

### Fixed

- Image builds failing when Alpine replaces a pinned package: `uv` is now copied from the digest-pinned `ghcr.io/astral-sh/uv` image instead of installed with apk, and the build stage no longer installs `openssl`

## [v1.4.2] - 2026-10-25

### Updated

- `uv=0.11.19-r1` from `uv=0.11.19-r0`

## [v1.4.1] - 2026-10-23

### Added

- Weekly dependency and security updates with Renovate
- CVE scans of the image on every pull request and weekly on the published image
- Nightly cleanup of test resource groups left behind by the end-to-end tests

### Changed

- Python packages are locked to exact versions with hashes in `app/requirements.txt`, generated from `app/requirements.in`
- Build dependencies are locked with hashes in `app/build-constraints.txt`, and the compilers are no longer installed in the build stage
- Container images and GitHub Actions are pinned to digests
- Alpine packages in the image, Terraform providers and the Azure CLI are pinned to exact versions
- The unused system `pip` is removed from the image
- End-to-end tests always run with OpenTofu instead of Terraform
- End-to-end tests run on a pinned AKS Kubernetes version instead of the AKS default

### Updated

- `python:3.15.1-alpine3.24` from `python:3.13-alpine3.21`
- `kubernetes==37.0.*` from `kubernetes==32.0.*`
- `packaging==26.*` from `packaging==25.*`
- `requests==2.34.*` from `requests==2.32.*` (security fix)
- `azure-identity==1.26.*` from `azure-identity==1.23.*`
- `azure-keyvault-certificates==4.11.*` from `azure-keyvault-certificates==4.9.*`
- `prometheus-client==0.26.*` from `prometheus-client==0.22.*`
- GitHub Actions to their latest major versions, and runners to `ubuntu-26.04`
- End-to-end tests: `azurerm` 5, `helm` 3 and `kubernetes` 3 Terraform providers, `kube-prometheus-stack` 92, terratest 1.0

## [v1.4.0] - 2026-07-21

### Added

- Regex support for the certificate name filter via a `regex:` prefix on `CERT_NAME_FILTER` / `certificates.filter`, enabling OR-matching and exclusions. Wildcards remain the default so existing configs are unchanged ([#26](https://github.com/rdvansloten/cert-manager-key-vault-sync/issues/26))
- Leader/follower role logging at startup, so standby pods report their role and the current leader
- `leaderElection.leaseDurationSeconds` and `leaderElection.renewIntervalSeconds` to the Helm chart to tune leader election
- `Taskfile.yml` with `dev:*` tasks to build, destroy and connect to a persistent local Azure dev environment (mirrors the test workflow without running the tests)
- `task` to `mise.toml`
- `.dockerignore` to shrink the Docker build context

### Changed

- `Detected Secrets` and `Detected Key Vault Certificates` startup logs are now single multi-line entries, filtered by the active name filter, and show the filter in the header
- Leader election now renews the lease well within its duration (default: a third of it) instead of at the same interval, preventing followers from racing the leader
- Loss of leadership now steps the pod down to standby and re-attempts acquisition instead of exiting the process
- Startup inventory and `sync_k8s_secrets_to_key_vault()` now list only `kubernetes.io/tls` secrets via a field selector to reduce per-cycle memory

### Fixed

- Unbounded memory growth over time caused by a version-check thread being spawned on every sync cycle; `schedule_version_check()` and `load_initial_state()` now run once
- `409 Conflict` on the leader election lease no longer terminates the Pod; conflicts and transient API errors are retried, and the Pod only steps down if it cannot renew within the lease duration
- Registry image is no longer deleted on destroy (`keep_remotely`), since Docker Hub does not support deletes via the registry API

### Updated

- Pinned the `azurerm` Terraform provider to `~> 4`, using `user_assigned_identity_id` on `azurerm_federated_identity_credential`
- Bumped the `kreuzwerker/docker` Terraform provider to `~> 4` from `3.1.2`, with explicit registry credential authentication
- `setup-buildx-action@v4` from `setup-buildx-action@v3` 
- `azure/login@v3` from `azure/login@v2`.
- `build-push-action@v7` from `build-push-action@v6`
- Documentation in wiki (regex certificate filter, leader election tuning)

## [v1.3.0] - 2025-05-31

### Changed

- References to cert-manager-key-vault-sync in Helm Chart are now replaced with Release.Name [20](https://github.com/rdvansloten/cert-manager-key-vault-sync/issues/20)
- Log output formatting

### Updated

- Tests to Go `1.24.x` from `1.21.x`
- Pinned the kreuzwerker/docker Terraform provider to stable version `3.1.2`

## [v1.2.0] - 2025-03-16

### Added

- `kopf` to enable high availability
- `ruff` for linting
- `terratest` tests
- `release: prometheus` label to ServiceMonitor to work with vanilla `kube_prometheus_stack`
- `mise` for package installations
- Leader election for multi-pod deployments

### Changed

- Tests now use terratest + Terraform instead of GitHub Workflows + Azure CLI
- Updated documentation in wiki
- Comments and formatting due to linting
- Switched to `uv` from `pip`
- Set default replicas to `3` from `1`

## [v1.1.0] - 2025-03-13

### Added

- Prometheus metrics endpoint

## [v1.0.0] - 2025-03-13

### Added

- Authentication using Service Principal

### Changed

- Moved `annotation`, `useNamespaces` and `checkInterval` under the key `certificates`

## [v0.2.0] - 2025-01-12

### Added

- Version check of the application at startup, and hourly afterwards. This log can be used for alerting in your log processor of choice. Can be opted out of using `versionCheck.enabled: false` in the Helm chart
- Packages `requests`, `packaging` and `threading`

### Removed

- `pyyaml` requirement, this is now unused after several changes

### Changed

- Upgraded to Python `3.13` from `3.12.4`
- Upgraded to alphine `3.21` from `unconstrained`
- Tests in GitHub Workflow [test-helm-chart.yaml](./.github/workflows/test-helm-chart.yaml) to check for Pod crashing
- Bumped package `azure-identity` package to `1.*` from `1.17.1`
- Bumped package `azure-keyvault-certificates` `4.*` from `4.8.0`
- Bumped package `kubernetes` to `30.*` from `30.10.0`
- Helm Chart updated to `v0.3.0` from `v0.2.2`

### Fixed

- `sync_k8s_secrets_to_key_vault()` has been rewritten to prevent memory leaks when processing increasing amounts of certificates. Can now process 1000-2000 certificates and stay under 128MiB usage
- Set `runs-on: ubuntu-22.04` in GitHub Workflows from `runs-on: latest` due to unavailable package providers during testing

## [v0.1.1] - 2024-09-21

### Removed

- Env variable for managed identity in `main.py`, this is auto-loaded now ([#6](https://github.com/rdvansloten/cert-manager-key-vault-sync/issues/6))
- Env variable for managed identity in `charts/cert-manager-key-vault-sync/templates/deployment.yaml`, this is auto-loaded in `main.py` ([#6](https://github.com/rdvansloten/cert-manager-key-vault-sync/issues/6))

### Changed

- Prefixed Helm version with `v` to match app version
- Adjusted `build-push-image.yaml` to read app version from `Chart.yaml`

### Fixed

- Lowercase `as` to uppercase `AS` in `./Dockerfile` to solve `WARN: FromAsCasing: 'as' and 'FROM' keywords' casing do not match (line 1)`
- Duplicate `arm64` request to solve `Duplicate platform result requested "linux/arm64"`

## [v0.1.0] - 2024-09-07

### Added

- Tests on an ephemeral AKS cluster, Key Vault and Managed Identity
- Documentation to render the Helm chart as Kubernetes manifests ([#3](https://github.com/rdvansloten/cert-manager-key-vault-sync/issues/3))
- A `CHANGELOG.md` file
- Support for `linux/arm64` (MacOS M1, Linux)

### Fixed

- Ability to upload duplicate Secret names from multiple namespaces using `useNamespaces=true` in `values.yaml`

### Changed

- Bumped the Python pyyaml package to `6.0.2` from `6.0.1`
- Bumped the Helm chart to `0.2.0`
- Renamed the release name from `cert-sync` to `cert-manager-key-vault-sync` in the Helm chart
