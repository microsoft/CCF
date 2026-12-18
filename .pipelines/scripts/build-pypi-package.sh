#!/bin/bash
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

set -euo pipefail
# Keep shell tracing (set -x) disabled to avoid logging credentials in authenticated index URLs.

case "${BUILD_SOURCEBRANCH:-}" in
    refs/tags/ccf-*)
        ;;
    *)
        echo "PyPI releases must be queued from a ccf-* tag" >&2
        exit 1
        ;;
esac

if [[ -z "${PIP_INDEX_URL:-}" ]]; then
    echo "PIP_INDEX_URL must be set by PipAuthenticate before building the release wheel" >&2
    exit 1
fi

# uv does not read pip's index configuration.
export UV_INDEX_URL="$PIP_INDEX_URL"

output_dir=${BUILD_SOURCESDIRECTORY:-$PWD}/out
mkdir -p "$output_dir"

python3 -c 'import sys; sys.exit("CCF requires Python 3.12 or newer") if sys.version_info < (3, 12) else None'

uv_install_dir=/tmp/ccf-uv
export PATH="$uv_install_dir:$PATH"
bash scripts/install_uv.sh "$uv_install_dir"
uv=$(command -v uv)

package_version=$(
    "$uv" run --no-project --with packaging \
        python scripts/derive_python_version.py "$BUILD_SOURCEBRANCH"
)
"$uv" version --project python --frozen "$package_version"

rm -rf python/dist
"$uv" build --wheel python
mapfile -t wheels < <(
    find python/dist -maxdepth 1 -type f -name 'ccf-*.whl' -print
)
if [[ ${#wheels[@]} -ne 1 ]]; then
    echo "Expected exactly one CCF wheel" >&2
    exit 1
fi
wheel=${wheels[0]}

scripts/validate_python_package.py "$wheel" "$package_version"

venv_dir=$(mktemp -d /tmp/ccf-wheel-test.XXXXXX)
cleanup() {
    if [[ -d "$venv_dir" && "$venv_dir" == /tmp/ccf-wheel-test.* ]]; then
        find "$venv_dir" -depth -delete
    fi
}
trap cleanup EXIT

"$uv" venv "$venv_dir"
"$uv" pip install --python "$venv_dir/bin/python" "$wheel"
"$venv_dir/bin/python" -c "import ccf.cose, ccf.ledger"

cp "$wheel" "$output_dir/"
