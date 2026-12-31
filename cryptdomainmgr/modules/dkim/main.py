#!/usr/bin/env python
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

from simpleloggerplus import simpleloggerplus as log
from cryptdomainmgr.modules.common.cdmconfighelper import getStateDir
from cryptdomainmgr.modules.common.cdmphasehelper import loadHandler, pendingSections
from cryptdomainmgr.modules.dkim.confighandler import DEFAULTKEEP

def prepare(config, state):
    for dkimSecName, dkimConfig, dkimState in pendingSections(config, state, 'dkim'):
        log.info('Preparing DKIM key for dkim-section: "{}"'.format(dkimSecName))
        statedir = getStateDir(config, 'dkim', dkimSecName)
        loadHandler('dkim', dkimConfig).prepare(dkimConfig, dkimState, statedir)
        makeSelectorUnique(dkimSecName, state.getSubstate('dkim'))

def rollover(config, state):
    for dkimSecName, dkimConfig, dkimState in pendingSections(config, state, 'dkim'):
        log.info('Applying DKIM key for dkim-section: "{}"'.format(dkimSecName))
        loadHandler('dkim', dkimConfig).rollover(dkimConfig, dkimState)

def cleanup(config, state):
    for dkimSecName, dkimConfig, dkimState in pendingSections(config, state, 'dkim'):
        log.info('Cleanup DKIM key for dkim-section: "{}"'.format(dkimSecName))
        # read by the domain handlers when removing outdated records
        dkimState.registerConfig({'keep': dkimConfig.get('keep', DEFAULTKEEP)})
        loadHandler('dkim', dkimConfig).cleanup(dkimConfig, dkimState)

def makeSelectorUnique(dkimSecName, dkimStates):
    """Sections sharing a keybasename get the same selector
    <keybasename>_<unixtime> if their keys are created within one second."""
    result = dkimStates.getSubstate(dkimSecName).result
    used = [s.result.get('keyname') for name, s in dkimStates.substate.items() if name != dkimSecName]
    while result['keyname'] in used:
        basename, timestamp = result['keyname'].rsplit('_', 1)
        result['keyname'] = '{}_{}'.format(basename, int(timestamp) + 1)
