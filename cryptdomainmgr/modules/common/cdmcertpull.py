#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

"""Certificate pull for service handlers.

Service handlers (apache2, dovecot, postfix, ...) can pull the staged
certificates of the cert sections they reference into their own
destination directory at rollover, instead of relying on the central
cert deployment (cert section destination). Enable with:

    [service:apache2]
    handler=apache2
    cert=mailcert            # cert section(s) to pull (also drives isReady)
    certdestination=/etc/apache2/ssl
"""

import os
import shutil
from simpleloggerplus import simpleloggerplus as log
from cryptdomainmgr.modules.common.cdmfilehelper import copyPrivate, domainDirName, makeDir

CERTRESULTFILES = ['fullchainfile', 'chainfile', 'certfile', 'keyfile']


def deployCertFiles(certResult, destRoot):
    """Copy the staged cert files into destRoot/<san>/, the private key
    readable by its owner only. Returns the directories written."""
    written = []
    for name in certResult['san']:
        dest = os.path.join(str(destRoot), domainDirName(name))
        makeDir(dest)
        for k in CERTRESULTFILES:
            # the stable names are symlinks to timestamped files
            src = os.path.realpath(certResult[k])
            destFile = os.path.join(dest, os.path.basename(certResult[k]))
            if 'keyfile' == k:
                copyPrivate(src, destFile)
            else:
                shutil.copy2(src, destFile)
            log.info('  {} -> {}'.format(src, destFile))
        written.append(dest)
    return written


def pullCerts(serviceConfig, state):
    """Copy the staged cert files of the referenced cert sections into
    certdestination/<san>/ (same layout as the cert module deployment).

    No-op when certdestination is unset/empty. Returns the list of
    destination directories written."""
    destRoot = serviceConfig.get('certdestination', '')
    if 0 == len(str(destRoot)):
        return []
    certNames = [c for c in serviceConfig.get('cert', []) if 'auto' != c and 'DEFAULT' != c]
    if 0 == len(certNames):
        log.warn('certdestination set but no cert section referenced (cert=...), no certificates pulled')
        return []
    copied = []
    for certName in certNames:
        result = state.getSubstate('cert').getSubstate(certName).result
        if 0 == len(result):
            log.warn('cert section "{}" has no result, skipping cert pull'.format(certName))
            continue
        copied.extend(deployCertFiles(result, destRoot))
    return copied
