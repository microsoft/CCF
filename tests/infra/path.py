# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import hashlib
import os
from contextlib import contextmanager
from shutil import copy2, rmtree

from loguru import logger as LOG


def build_bin_path(bin_name, binary_dir="."):
    return os.path.join(binary_dir, os.path.normpath(bin_name))


def create_dir(dir_path):
    # Remove directory if it already exists
    if os.path.isdir(dir_path):
        rmtree(dir_path)
    os.mkdir(dir_path)


def copy_dir(src_path, dst_path):
    copy2(src_path, dst_path)


def compute_file_checksum(file_name):
    h = hashlib.sha256()
    with open(file_name, "rb") as f:
        for b in iter(lambda: f.read(4096), b""):
            h.update(b)
    return h.hexdigest()


@contextmanager
def working_dir(path):
    cwd = os.getcwd()
    LOG.info(f"cd {path}")
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(cwd)
