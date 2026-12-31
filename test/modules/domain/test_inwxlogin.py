#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# Offline tests for the login data passed to dnsuptools.

import unittest
from unittest import mock

from cryptdomainmgr.cdmconfighandler import ConfigReader
from cryptdomainmgr.cdmstatehandler import StateHandler
from cryptdomainmgr.modules.cert.main import createDomainAccessTable
from cryptdomainmgr.modules.domain import handlerdnsuptools

DOMAIN = 'example.org'


def readConfig(*entries):
    cr = ConfigReader()
    cr.setContentList(['\n'.join(['[domain]', 'handler=dnsuptools/inwx', 'user=me', 'passwd=geheim', *entries, '[domain:' + DOMAIN + ']'])])
    cr.open()
    cr.interprete(None)
    return cr.config


class TestInwxLogin(unittest.TestCase):

    def login(self, config):
        """Login data set by each phase."""
        state = StateHandler()
        with mock.patch.object(handlerdnsuptools.dnsuptools, 'DNSUpTools') as dnsup:
            handler = dnsup.return_value.handler
            handlerdnsuptools.update(config['domain'][DOMAIN], StateHandler(), DOMAIN)
            handlerdnsuptools.prepare(config['domain'][DOMAIN], StateHandler(), DOMAIN, state)
            handlerdnsuptools.cleanup(config['domain'][DOMAIN], StateHandler(), DOMAIN, state)
        return handler

    def testSharedSecretIsUsedInAllPhases(self):
        handler = self.login(readConfig('sharedsecret=ABC DEF'))
        # spaces are only for readability
        self.assertEqual([mock.call({'default': 'ABCDEF', DOMAIN: 'ABCDEF'})] * 3, handler.setSharedSecretDict.call_args_list)
        self.assertEqual([mock.call({'default': 'geheim', DOMAIN: 'geheim'})] * 3, handler.setPasswdDict.call_args_list)

    def testNoSharedSecretByDefault(self):
        self.login(readConfig()).setSharedSecretDict.assert_not_called()

    def testSharedSecretIsAvailableForTheAcmeChallenge(self):
        access = createDomainAccessTable(readConfig('sharedsecret=ABC'), [DOMAIN])
        self.assertEqual('ABC', access[DOMAIN]['sharedsecret'])


if __name__ == '__main__':
    unittest.main()
