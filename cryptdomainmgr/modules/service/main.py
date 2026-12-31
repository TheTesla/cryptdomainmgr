#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

import inspect
from simpleloggerplus import simpleloggerplus as log
from cryptdomainmgr.modules.common.cdmphasehelper import loadHandler, pendingSections

# handlers may accept an optional 4th argument with the complete config
# (needed by e.g. handleropendkim to resolve the domain references of a
# dkim section); old 3-argument handlers keep working
def callHandler(handler, phaseName, config, serviceConfig, serviceState, state):
    args = [serviceConfig, serviceState, state]
    if 3 < len(inspect.signature(getattr(handler, phaseName)).parameters):
        args.append(config)
    getattr(handler, phaseName)(*args)

def runServices(phaseName, config, state):
    for serviceSecName, serviceConfig, serviceState in pendingSections(config, state, 'service'):
        log.info('{} service for section "{}"'.format(phaseName.capitalize(), serviceSecName))
        log.debug(serviceConfig)
        callHandler(loadHandler('service', serviceConfig), phaseName, config, serviceConfig, serviceState, state)

def prepare(config, state):
    runServices('prepare', config, state)

def rollover(config, state):
    runServices('rollover', config, state)

def cleanup(config, state):
    runServices('cleanup', config, state)
