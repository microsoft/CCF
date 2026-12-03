# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

ARG BASE_IMAGE=mcr.microsoft.com/azurelinux-beta/base/core:4.0
FROM ${BASE_IMAGE}

RUN dnf -y update

# Basic dev deps, helps smoothly install VSCode server. There is no
# build-essential meta-package, so install the toolchain explicitly.
# gawk provides awk, which the VSCode server's check-requirements.sh needs; the
# minimal base image ships without it.
RUN dnf -y install gcc gcc-c++ make binutils gawk tar gzip ca-certificates git curl
