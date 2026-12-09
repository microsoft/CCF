FROM mcr.microsoft.com/azurelinux/core:4 AS build

# Install the shared libraries CCF applications link against, and their
# dependencies, into a staging location then copy into the final distroless
# image
RUN mkdir /staging \
    && dnf install -y --use-host-config --installroot /staging \
        --setopt=install_weak_deps=False \
        libcurl \
        libstdc++ \
        libuv \
        openssl-libs \
    && dnf clean all \
    && rm -rf /staging/etc/dnf \
    && rm -rf /staging/run/* \
    && rm -rf /staging/var/cache/libdnf5 \
    && find /staging/var/log -type f -size +0 -delete

FROM mcr.microsoft.com/azurelinux/core:4-distroless-minimal

COPY --from=build /staging/ .
