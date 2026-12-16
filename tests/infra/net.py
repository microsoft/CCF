# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import socket
from random import randrange as rr


def expand_localhost(ipv6=False):
    if ipv6:
        return "::1"
    else:
        return ".".join(str(b) for b in (127, rr(1, 255), rr(1, 255), rr(2, 255)))


def ipv6_loopback_available():
    """Returns True if the IPv6 loopback address (::1) can be bound, i.e. IPv6
    is available on this host. Some CI environments disable IPv6."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False
