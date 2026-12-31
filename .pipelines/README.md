# OneBranch release pipeline

## PyPI

`pypi.official.yml` builds the `ccf` wheel in OneBranch and publishes it to public PyPI through ESRP and directly to an internal Azure Artifacts feed.
After the corresponding GitHub Release is reviewed and published, the pipeline is manually queued from its `ccf-*` tag.
It builds the wheel from that tag, validates its metadata, and installs it in a clean environment.
ESRP and PyPI reject attempts to overwrite an existing package version.

The Azure DevOps pipeline must reference `/.pipelines/pypi.official.yml` and have access to an Azure DevOps Library variable group named `ccf-esrp-pypi` containing:

- `ESRP_SERVICE_CONNECTION`
- `ESRP_KEY_VAULT_NAME`
- `ESRP_SIGN_CERT_NAME`
- `ESRP_AUTH_CERT_NAME`
- `ESRP_CLIENT_ID`
- `ESRP_OWNERS`
- `ESRP_APPROVERS`
- `ESRP_MAIN_PUBLISHER`
- `ESRP_DOMAIN_TENANT_ID`

The service connection, Key Vault, certificates, client registration, owners, and approvers must belong to the CCF ESRP PyPI registration.
Owners and approvers must be different people.

### Dependency downloads

The build authenticates to PySCITT's Azure Artifacts feed `accl-cts-ccf-external-dependencies` using `PipAuthenticate@1`.
Confirm that the feed owners approve CCF's use and grant the build identity access before running the pipeline.
The feed must supply the dependencies needed for version derivation, wheel building, and clean-install validation, either directly or through an approved PyPI upstream.
The build identity needs Feed Reader access for saved packages, or Feed and Upstream Reader (Collaborator) access to save packages from upstream sources.
The feed and its package-download destinations must be reachable under OneBranch network isolation.

The build script requires the task's `PIP_INDEX_URL` and exports it as `UV_INDEX_URL`, because uv does not read pip-specific configuration.
Shell tracing is disabled so that authenticated index URLs are not logged.
Package Feed Proxy is not used.

### Internal publication

Before running, define `CCF_INTERNAL_PYPI_UPLOAD_URL` in the `ccf-esrp-pypi` variable group as the approved internal feed's Python upload URL, available from Azure Artifacts under **Connect to feed > Python**.
For example, a project-scoped URL has the form `https://pkgs.dev.azure.com/<organization>/<project>/_packaging/<feed>/pypi/upload/`.
Do not include credentials in this value.
The publication destination is required and is not assumed to be the dependency feed.
The upload script rejects missing or unresolved configuration and URLs outside the supported Azure Artifacts HTTPS endpoints.

The `internal_release` stage downloads the validated `drop_build_ccf` artifact from the current run and uploads the same wheel without rebuilding it.
It authenticates using `System.AccessToken`; grant the internal publication job's build identity Feed Publisher (Contributor) access to the destination feed and any necessary cross-project access.
No personal access token is stored in the repository.
Confirm the direct-publication ingestion and quarantine policy with the feed owners; this pipeline does not disable or bypass feed policy.

The internal and ESRP release stages depend only on a successful build and run independently in parallel for `ccf-*` tags.
An internal publication does not wait for ESRP approval or successful public publication.
Confirm that any required internal release approvals are configured on the appropriate Azure DevOps resources before enabling the pipeline.
Either destination may succeed while the other fails, and a successful publication is not rolled back.
Missing internal configuration fails the internal stage but does not prevent the independent ESRP stage from publishing publicly.
Uploads do not silently skip existing versions or treat authentication and network failures as success.
If publication is incomplete, inspect both destinations and follow the new-version procedure below rather than rerunning the whole release or overwriting an existing version.

This pipeline is the only Python package publisher.
GitHub Actions no longer builds, attaches, or publishes Python wheels as part of the main CCF release.
Release-build tests use the latest package already published on PyPI no newer than the CCF version under test, including prereleases; normal development and CI tests continue to use the local package.

Attestation is disabled for Python packages published to PyPI.
A GitHub workflow that downloads an already-built wheel cannot establish OneBranch build provenance.
The GitHub release attestation workflow continues to cover non-Python artifacts only.

After ESRP confirms publication, no additional GitHub workflow is required.
If publication is incomplete, do not republish the wheel or move or recreate the tag; skip that version and publish a new version.

Before publication, the pipeline verifies that:

- It was queued from a `ccf-*` tag.
- The tag can be converted to a public Python version, including prereleases such as `ccf-8.0.0-dev10` and `ccf-8.0.0-rc0`.
- Exactly one `ccf` wheel is built.
- The wheel name and version match the tag.
- The wheel installs in a clean environment.

Before building the wheel, `uv version` writes the normalized tag to the static `project.version` field in the pipeline's copy of `python/pyproject.toml`.
No version-bump commit or matching changelog section is needed.
