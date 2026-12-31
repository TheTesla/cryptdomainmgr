#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

import os
import re
from simpleloggerplus import simpleloggerplus as log
from cryptdomainmgr.modules.common.cdmcertpull import CERTRESULTFILES, deployCertFiles
from cryptdomainmgr.modules.common.cdmconfighelper import getStateDir

def createDomainAccessTable(config, domains):
    domainAccessTable = {}
    for d in domains:
        domainConfig = config['domain'][d]
        paramKeys = domainConfig['accessparams']
        domainAccessTable[d] = {k: domainConfig[k] for k in paramKeys}
    return domainAccessTable


def getCertHandler(certConfig):
    """Resolve the cert handler module for the configured handler name.

    Falls back to the acme handler when the configured handler does not
    exist (e.g. configurations for handlers removed from the project)."""
    handlerNames = certConfig['handler'].split('/')
    try:
        return __import__('cryptdomainmgr.modules.cert.handler' + str(handlerNames[0]),
                          fromlist=('cryptdomainmgr', 'modules', 'cert'))
    except ImportError:
        log.warn('cert handler "{}" not available, falling back to the acme handler'.format(handlerNames[0]))
        certConfig['handler'] = 'acme'
        return __import__('cryptdomainmgr.modules.cert.handleracme',
                          fromlist=('cryptdomainmgr', 'modules', 'cert'))


def prepare(config, state):
    subState = state.getSubstate('cert')
    for certSecName, certConfig in config['cert'].items():
        if 'DEFAULT' == certSecName:
            continue
        if 'handler' not in certConfig:
            continue
        certState = subState.getSubstate(certSecName)
        if certState.isDone():
            continue
        domains = [k for k,v in config['domain'].items() if 'cert' in v and certSecName in v['cert']]
        if 0 == len(domains):
            # no domain references this section (e.g. an inheritance group
            # section used only as an inherit= parent): nothing to issue
            certState.setOpStateDone()
            continue
        log.info('Create certificate for section "{}"'.format(certSecName))
        log.info('  -> {}'.format(', '.join(domains)))
        log.debug(certConfig)
        domainAccessTable = createDomainAccessTable(config, domains)
        handler = getCertHandler(certConfig)
        statedir = getStateDir(config, 'cert', certSecName)
        handler.prepare(certConfig, certState, statedir, domains, domainAccessTable)

def rollover(config, state):
    subState = state.getSubstate('cert')
    for certSecName, certConfig in config['cert'].items():
        if 'DEFAULT' == certSecName:
            continue
        if 'handler' not in certConfig:
            continue
        certState = subState.getSubstate(certSecName)
        if certState.isDone():
            continue
        domains = [k for k,v in config['domain'].items() if 'cert' in v and certSecName in v['cert']]
        if 0 == len(domains):
            # inheritance group section without its own certificate: no
            # result to deploy
            certState.setOpStateDone()
            continue
        log.info('Apply certificate for section "{}"'.format(certSecName))
        copyCert(certConfig, certState)
        certState.setOpStateDone()

def cleanup(config, state):
    subState = state.getSubstate('cert')
    for certSecName, certConfig in config['cert'].items():
        if 'DEFAULT' == certSecName:
            continue
        if 'handler' not in certConfig:
            continue
        certState = subState.getSubstate(certSecName)
        if certState.isDone():
            continue
        domains = [k for k,v in config['domain'].items() if 'cert' in v and certSecName in v['cert']]
        if 0 == len(domains):
            # inheritance group section without its own certificate: no
            # result files to clean up
            certState.setOpStateDone()
            continue
        log.info('Cleanup certificate for section "{}"'.format(certSecName))
        delOldCert(certConfig, certState)
        certState.setOpStateDone()

def copyCert(certConfig, certState):
    if not certConfig.get('destination'):
        log.info('  no destination configured, certificate is not deployed centrally')
        return
    deployCertFiles(certState.result, certConfig['destination'])

def delOldCert(certConfig, certState):
    """Remove the files of previous certificates: <name>-<timestamp>.pem in
    the staging directory and, left by old versions, at the destination.
    Other files are not touched."""
    current = [certState.result[k] for k in CERTRESULTFILES]
    preserve = set(current) | set(os.path.realpath(e) for e in current)
    stems = [os.path.splitext(os.path.basename(e))[0] for e in current]
    outdated = re.compile(r'({})-\d+\.(pem|csr)'.format('|'.join(re.escape(e) for e in stems)))
    dirs = set(os.path.dirname(e) for e in preserve)
    if certConfig.get('destination'):
        dirs.update(os.path.join(certConfig['destination'], san) for san in certState.result['san'])
    for directory in dirs:
        if not os.path.isdir(directory):
            continue
        for name in os.listdir(directory):
            filename = os.path.join(directory, name)
            if outdated.fullmatch(name) and filename not in preserve and os.path.realpath(filename) not in preserve:
                log.info('  rm {}'.format(filename))
                os.remove(filename)
