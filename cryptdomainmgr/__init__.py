#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

from importlib import metadata

# the version is maintained in pyproject.toml only
try:
    __version__ = metadata.version('cryptdomainmgr')
except metadata.PackageNotFoundError:
    # running from a checkout without installation
    __version__ = '0+unknown'
