#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

from cryptdomainmgr.modules.common.cdmconfighelper import processConfig, resolveAuto


# Default handling
# DEFAULT section overwritten by handler default configuration overwr. by explicit configuration

def interpreteValues(cr, args):
    serviceConfig = args['config'][args['secname']]
    depends = args['content']['depends'].replace(' ','').split(',')
    serviceConfig['depends'] = set(depends) if 0 < len(depends[0]) else {}
    for depend in depends:
        if depend in args['content']:
            serviceConfig[depend] = resolveAuto(cr, args['content'][depend], depend)
            serviceConfig.setdefault('requires', {})[depend] = set(serviceConfig[depend])


def readHandlerDefault(args):
    handlerName = ''
    if 'handler' not in args['content']:
        handlerName = 'auto'
    else:
        handlerName = args['content']['handler']
    if 'auto' == handlerName:
        handlerName = args['secname']
    if 'DEFAULT' == args['secname']:
        return
    handlerNames = handlerName.split('/')
    handler = __import__('cryptdomainmgr.modules.{}.handler{}'.format(str(args['module']), handlerNames[0]), fromlist=('cryptdomainmgr', 'modules', str(args['module'])))
    args['config'][args['secname']].update(handler.defaultConfig)
    args['config'][args['secname']].update({'handler': handlerName})


def interpreteConfig(cr, sh):
    return processConfig(cr, 'service', preOp=readHandlerDefault, postOp=lambda x: interpreteValues(cr, x), defaultConfig={'container': 'false', 'depends': ''})
