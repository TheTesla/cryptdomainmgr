#!/usr/bin/env python
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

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

def interpreteValues(args):
    dkimConfig = args['config'][args['secname']]
    if 'keep' not in dkimConfig:
        return
    keep = str(dkimConfig['keep'])
    if not keep.isdecimal() or 1 > int(keep):
        raise ValueError('[dkim:{}] keep={}: must be an integer >= 1'.format(args['secname'], keep))
    dkimConfig['keep'] = int(keep)

def interpreteConfig(cr, sh):
    return processConfig(cr, 'dkim', preOp=readHandlerDefault, postOp=interpreteValues, defaultConfig={'keysize': 2048})


