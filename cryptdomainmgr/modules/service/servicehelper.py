#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

from subprocess import check_output
from simpleloggerplus import simpleloggerplus as log

def getDKIMDomains(config, dkimSecName):
    """Domains whose dkim section references dkimSecName, resolved from
    the domain sections (dkimAggrAdd contains the referenced dkim section
    names with op=auto)."""
    domains = []
    for domainSecName, domainConfig in config['domain'].items():
        if 'DEFAULT' == domainSecName:
            continue
        for e in domainConfig.get('dkimAggrAdd', []):
            if e.get('content') == dkimSecName:
                domains.append(domainSecName)
                break
    return domains


def serviceAction(serviceName, action):
    try:
        return check_output(('sudo', 'systemctl', action, serviceName))
    except Exception as e:
        log.error(e)
    try:
        return check_output(('systemctl', action, serviceName))
    except Exception as e:
        log.error(e)
    if 'reload' == action:
        try:
            return check_output(('killall', serviceName, '-s', 'SIGHUP'))
        except Exception as e:
            log.error(e)
    raise RuntimeError('{} of {} failed'.format(action, serviceName))

def reloadService(serviceName):
    return serviceAction(serviceName, 'reload')

def restartService(serviceName):
    return serviceAction(serviceName, 'restart')

def startService(serviceName):
    return serviceAction(serviceName, 'start')

def stopService(serviceName):
    return serviceAction(serviceName, 'stop')


