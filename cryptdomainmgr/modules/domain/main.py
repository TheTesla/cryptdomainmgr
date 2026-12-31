#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

from simpleloggerplus import simpleloggerplus as log
from cryptdomainmgr.modules.common.cdmphasehelper import loadHandler, pendingSections
from cryptdomainmgr.modules.common.cdmstatehelper import isReady


def update(config, state):
    for domainSecName, domainConfig, domainState in pendingSections(config, state, 'domain'):
        log.info('Create resource records for section "{}"'.format(domainSecName))
        log.debug(domainConfig)
        caaAuto(domainSecName, domainConfig, config)
        loadHandler('domain', domainConfig).update(domainConfig, domainState, domainSecName)

def prepare(config, state):
    for domainSecName, domainConfig, domainState in pendingSections(config, state, 'domain'):
        domainState.setOpStateWaiting()
        if not isReady(domainConfig, state, ['cert', 'dkim']):
            continue
        log.info('Create resource records for section "{}"'.format(domainSecName))
        log.debug(domainConfig)
        domainState.setOpStateRunning()
        loadHandler('domain', domainConfig).prepare(domainConfig, domainState, domainSecName, state)

def rollover(config, state):
    for domainSecName, domainConfig, domainState in pendingSections(config, state, 'domain'):
        loadHandler('domain', domainConfig).rollover(domainConfig, domainState, domainSecName, state)

def cleanup(config, state):
    for domainSecName, domainConfig, domainState in pendingSections(config, state, 'domain'):
        log.info('Remove outdated resource records for section "{}"'.format(domainSecName))
        loadHandler('domain', domainConfig).cleanup(domainConfig, domainState, domainSecName, state)


def caaAuto(domainSecName, domainConfig, config):
    """Replace caa=auto by the CAs of the certificates of the domain."""
    caaAdd = domainConfig.get('caaAggrAdd', [])
    if 'auto' not in [e.get('flag') for e in caaAdd]:
        return
    resolved = [e for e in caaAdd if 'auto' != e.get('flag')]
    for certSecName in domainConfig.get('cert', []):
        caa = config['cert'][certSecName]['caa']
        if caa and caa not in resolved:
            resolved.append(dict(caa))
    if 0 == len(resolved):
        # do not remove the existing records without a replacement
        log.warn('caa=auto of domain:{} has no certificate with a known CA, CAA records are not changed'.format(domainSecName))
        domainConfig['caaAggrDel'] = []
    domainConfig['caaAggrAdd'] = resolved
