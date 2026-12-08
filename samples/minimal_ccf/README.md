# Minimal CCF Runtime Image

This repository provides scripts and Dockerfiles to build a minimal CCF runtime image and a sample application image based on it.

## Structure

- **ccf_runtime/**: Contains a Dockerfile to build a minimal Azure Linux 4 runtime image with only the libraries a CCF application requires.
- **my_app/**: Contains a Dockerfile to build a sample application image using the `ccf_runtime` image as its base, taking `js_generic` from the `ccf_devel` package of a CCF release.
- **use_minimal_ccf.sh**: Script to build both images.
- **run_app.sh**: Script to run the sample application in a container.

## Usage

Run `use_minimal_ccf.sh` to build the images, then `run_app.sh` to start the sample application.

The images are based on Azure Linux 4, so they need a CCF release built for it, which is 8.0 or later.
`use_minimal_ccf.sh` uses the latest release unless `CCF_VERSION` is set, for example `CCF_VERSION=8.0.0-rc0 ./use_minimal_ccf.sh`.
