#!/bin/bash
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

set -euo pipefail

case "${BUILD_SOURCEBRANCH:-}" in
    refs/tags/ccf-*)
        ;;
    *)
        echo "Internal releases must be queued from a ccf-* tag" >&2
        exit 1
        ;;
esac

if [[ ! "${UV_PUBLISH_URL:-}" =~ ^https://(pkgs\.dev\.azure\.com|[[:alnum:]-]+\.pkgs\.visualstudio\.com)(/[^@?#[:space:]]+)?/_packaging/[^/@?#[:space:]]+/pypi/upload/?$ ]]; then
    echo "CCF_INTERNAL_PYPI_UPLOAD_URL must be an HTTPS Azure Artifacts Python upload URL without credentials" >&2
    exit 1
fi
if [[ -z "${UV_PUBLISH_USERNAME:-}" || -z "${UV_PUBLISH_PASSWORD:-}" || "$UV_PUBLISH_PASSWORD" == '$('* ]]; then
    echo "Azure Artifacts publication requires a username and pipeline access token" >&2
    exit 1
fi
if [[ $# -ne 1 || ! -d "$1" ]]; then
    echo "Expected a directory containing the validated CCF wheel" >&2
    exit 1
fi

mapfile -t wheels < <(find "$1" -type f -name 'ccf-*.whl' -print)
if [[ ${#wheels[@]} -ne 1 ]]; then
    echo "Expected exactly one validated CCF wheel" >&2
    exit 1
fi

uv_install_dir=/tmp/ccf-uv
export PATH="$uv_install_dir:$PATH"
bash scripts/install_uv.sh "$uv_install_dir"
uv=$(command -v uv)

"$uv" publish "${wheels[0]}"
