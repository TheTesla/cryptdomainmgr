#!/usr/bin/env python
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

import re

from cryptdomainmgr.modules.common.cdmconfighelper import processConfig


# Default handling
# DEFAULT section overwritten by handler default configuration overwr. by explicit configuration

def readHandlerDefault(args):
    if not 'keybasename' in args['content']:
        args['content']['keybasename'] = str(args['secname'])
    if 'handler' in args['content']:
        handlerNames = args['content']['handler'].split('/')
        handler = __import__('cryptdomainmgr.modules.{}.handler{}'.format(str(args['module']), handlerNames[0]), fromlist=('cryptdomainmgr', 'modules', str(args['module'])))
        args['config'][args['secname']].update(handler.defaultConfig)

# number of published keys (current one included) left in DNS by cleanup
DEFAULTKEEP = 2

SECONDS = {'h': 3600, 'd': 86400, 'w': 7 * 86400}

def parseKeep(keep):
    """keep is a number of keys ("2") or the time a key is kept after it
    was replaced ("36h", "14d", "2w"). Returns (number, seconds): with a
    time, the number covers the current key only."""
    m = re.fullmatch(r'([0-9]+)([hdw]?)', str(keep))
    if m is None or 1 > int(m.group(1)):
        raise ValueError('keep={}: must be a number of keys or a time like 36h, 14d or 2w, at least 1'.format(keep))
    if m.group(2):
        return 1, int(m.group(1)) * SECONDS[m.group(2)]
    return int(m.group(1)), 0

def interpreteValues(args):
    dkimConfig = args['config'][args['secname']]
    if 'keep' not in dkimConfig:
        return
    try:
        parseKeep(dkimConfig['keep'])
    except ValueError as e:
        raise ValueError('[dkim:{}] {}'.format(args['secname'], e)) from None

def interpreteConfig(cr, sh):
    return processConfig(cr, 'dkim', preOp=readHandlerDefault, postOp=interpreteValues, defaultConfig={'keysize': 2048})


