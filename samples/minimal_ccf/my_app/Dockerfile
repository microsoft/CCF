ARG CCF_RUNTIME_IMAGE=ccf_runtime

FROM mcr.microsoft.com/azurelinux/core:4 AS build

ARG CCF_VERSION

# Release tags separate a pre-release suffix with "-", package file names
# with "_"
RUN cd /tmp && \
    curl -fsSL -o ccf_devel.rpm https://github.com/microsoft/CCF/releases/download/ccf-${CCF_VERSION}/ccf_devel_${CCF_VERSION//-/_}_x86_64.rpm && \
    dnf install -y ./ccf_devel.rpm

# Use CCF minimal runtime image as base for the final image
FROM ${CCF_RUNTIME_IMAGE}

# Put js_generic on PATH as a sample application binary. Replace this with the
# actual intended application binary when adapting this image.
COPY --from=build /opt/ccf/bin/js_generic /usr/bin/js_generic
