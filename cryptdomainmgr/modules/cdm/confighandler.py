#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

from simpleloggerplus import simpleloggerplus as log
from cryptdomainmgr.modules.common.cdmconfighelper import activeSections, processConfig, resolveAuto

def interpreteValues(cr, args):
    cdmConfig = args['config'][args['secname']]
    depends = args['content']['depends'].replace(' ','').split(',')
    cdmConfig['depends'] = list(set(depends))
    for depend in depends:
        if depend not in args['content']:
            continue
        cdmConfig[depend] = resolveAuto(cr, args['content'][depend], depend)
        for missing in set(cdmConfig[depend]) - set(activeSections(cr, depend)):
            log.warn('Section {}:{} referenced in section cdm does not exist or has no handler!'.format(depend, missing))
        cdmConfig.setdefault('requires', {})[depend] = cdmConfig[depend]

def interpreteConfig(cr, sh):
    return processConfig(cr, 'cdm', preOp=None, postOp=lambda x: interpreteValues(cr, x),
                         defaultConfig={'statedir': '/var/cryptdomainmgr',
                                        'depends': 'cert, domain, dkim, dhparam, service',
                                        'cert': 'auto', 'dkim': 'auto', 'dhparam': 'auto',
                                        'domain': 'auto', 'service': 'auto'})
