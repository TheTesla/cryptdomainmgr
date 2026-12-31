#!/usr/bin/env python
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

import importlib

def loadHandler(module, section):
    """Handler module selected by the handler=<name>[/<option>] config key."""
    name = section['handler'].split('/')[0]
    return importlib.import_module('cryptdomainmgr.modules.{}.handler{}'.format(module, name))

def pendingSections(config, state, module):
    """Yield (name, config, state) of the sections a phase has to process:
    named sections with a handler which are not done yet."""
    subState = state.getSubstate(module)
    for secName, secConfig in config[module].items():
        if 'DEFAULT' == secName or 'handler' not in secConfig:
            continue
        secState = subState.getSubstate(secName)
        if not secState.isDone():
            yield secName, secConfig, secState
