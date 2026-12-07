#!/bin/bash
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

set -eu
set -o pipefail

CCF_VERSION=${CCF_VERSION:-$(curl -Ls -o /dev/null -w '%{url_effective}' https://github.com/microsoft/CCF/releases/latest | sed 's/^.*ccf-//')}
if ! [[ "${CCF_VERSION}" =~ ^([0-9]+)\. ]] || [ "${BASH_REMATCH[1]}" -lt 8 ]; then
    echo "CCF ${CCF_VERSION} is not built for Azure Linux 4: set CCF_VERSION to an 8.x release" >&2
    exit 1
fi

ccf_target=ccf_runtime
docker build \
    -t ${ccf_target} \
    --no-cache \
    -f ./${ccf_target}/Dockerfile \
    .

# Using ccf_runtime image to the sample app build to use as final image
my_app_target=my_app
docker build \
    -t ${my_app_target} \
    --no-cache \
    --build-arg CCF_VERSION=$CCF_VERSION \
    --build-arg CCF_RUNTIME_IMAGE=${ccf_target} \
    -f ./${my_app_target}/Dockerfile \
    .
