#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

import os
import shutil

def makeDir(dirname):
    os.makedirs(dirname, exist_ok=True)

def domainDirName(domain):
    """Directory name for the files of a domain, * is special in many tools."""
    return '_wildcard' + domain[1:] if '*' == domain[:1] else domain

def openPrivate(filename):
    """Open a file for (binary) writing which is accessible by its owner
    only. The mode is set before anything is written, also for a file which
    exists already."""
    fd = os.open(filename, os.O_WRONLY | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    os.ftruncate(fd, 0)
    return os.fdopen(fd, 'wb')

def copyPrivate(src, dest):
    with open(src, 'rb') as srcFile, openPrivate(dest) as destFile:
        shutil.copyfileobj(srcFile, destFile)
