#!/usr/bin/env python
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

import os
from subprocess import check_output, CalledProcessError
from simpleloggerplus import simpleloggerplus as log
from cryptdomainmgr.modules.common.cdmconfighelper import getStateDir
from cryptdomainmgr.modules.common.cdmphasehelper import loadHandler, pendingSections

def prepare(config, state):
    for dhparamSecName, dhparamConfig, dhparamState in pendingSections(config, state, 'dhparam'):
        log.info('Create dhparams for section "{}"'.format(dhparamSecName))
        log.debug(dhparamConfig)
        statedir = getStateDir(config, 'dhparam', dhparamSecName)
        loadHandler('dhparam', dhparamConfig).prepare(dhparamConfig, dhparamState, statedir, dhparamSecName)

def rollover(config, state):
    for dhparamSecName, dhparamConfig, dhparamState in pendingSections(config, state, 'dhparam'):
        log.info('Apply dhparams for section "{}"'.format(dhparamSecName))
        copyDH(dhparamConfig, dhparamState)
        dhparamState.setOpStateDone()

def cleanup(config, state):
    for dhparamSecName, dhparamConfig, dhparamState in pendingSections(config, state, 'dhparam'):
        log.info('Cleanup dhparams for section "{}"'.format(dhparamSecName))
        dhparamState.setOpStateDone()

def copyDH(dhparamConfig, dhparamState):
    if 'tmpfile' not in dhparamState.result:
        return
    src = os.path.realpath(dhparamState.result['tmpfile'])
    dest = os.path.realpath(dhparamConfig['filename'])
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    log.info('  {} -> {}'.format(src, dest))
    try:
        rv = check_output(('cp', '-rfLT', str(src), str(dest)))
    except CalledProcessError as e:
        log.error(e.output)
        raise(e)







