#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# complete phase runs: scheduling, state file, locking, failure handling

import fcntl
import json
import os
import tempfile
import time
import unittest
from unittest import mock

from cryptdomainmgr.cdmconfighandler import ConfigReader
from cryptdomainmgr.cdmcore import ManagedDomain
from cryptdomainmgr.modules.dkim import handleropenssl


class TestRun(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.statedir = os.path.join(tmp.name, 'state')
        self.dkim = '[dkim:mydkim]\nhandler=openssl\nkeysize=1024\nkeylocation=' + os.path.join(tmp.name, 'keys')

    def run_(self, content, phase='next', cdm=''):
        mgr = ManagedDomain()
        mgr.run([], phase, '[cdm]\nstatedir={}\n{}\n{}'.format(self.statedir, cdm, content))
        return mgr

    def savedState(self):
        with open(os.path.join(self.statedir, 'state.json')) as f:
            return json.load(f)

    def testUnfinishedSectionFailsTheRun(self):
        with self.assertRaisesRegex(RuntimeError, 'service/apache2'):
            self.run_('[service:apache2]\ncert=typo', 'rollover')

    def testUnfinishedSectionOfInactiveModuleIsIgnored(self):
        self.run_(self.dkim, 'prepare')
        self.run_(self.dkim, 'update')  # dkim has no update phase

    def testFailedPhaseIsRepeatedByNext(self):
        self.run_(self.dkim)
        before = self.savedState()
        with mock.patch.object(handleropenssl, 'copyDKIM', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.run_(self.dkim)
        self.assertEqual(before, self.savedState())
        mgr = self.run_(self.dkim)
        self.assertEqual('cleanup', mgr.sh.result['nextphase'])

    def testInterruptedSaveKeepsThePreviousState(self):
        self.run_(self.dkim)
        before = self.savedState()
        with mock.patch('cryptdomainmgr.cdmstatehandler.json.dump', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.run_(self.dkim)
        self.assertEqual(before, self.savedState())

    def testParallelRunIsRefused(self):
        os.makedirs(self.statedir)
        with open(os.path.join(self.statedir, 'lock'), 'w') as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            with self.assertRaisesRegex(RuntimeError, 'another'):
                self.run_('')
        self.run_('')

    def testMinintervalSkipsTooEarlyPhase(self):
        self.run_(self.dkim, cdm='mininterval=3600')
        before = self.savedState()
        self.run_(self.dkim, cdm='mininterval=3600')
        self.assertEqual(before, self.savedState())
        later = time.time() + 3601
        with mock.patch('cryptdomainmgr.cdmcore.time.time', return_value=later):
            self.run_(self.dkim, cdm='mininterval=3600')
        self.assertEqual('cleanup', self.savedState()['result']['nextphase'])

    def testMinintervalDoesNotDelayUpdate(self):
        self.run_(self.dkim, cdm='mininterval=3600')
        mgr = self.run_(self.dkim, 'update', cdm='mininterval=3600')
        self.assertTrue(mgr.sh.isDone())

    def testModulesRunInDependencyOrder(self):
        cr = ConfigReader()
        cr.setContentList(['[service:apache2]\n[domain]\n[cdm]\n[dkim]\n[cert]\n[dhparam]'])
        cr.open()
        cr.interprete(None)
        self.assertEqual(['dhparam', 'cert', 'dkim', 'domain', 'service', 'cdm'], cr.sections)


class TestConfigFiles(unittest.TestCase):

    def testMissingConfigFileIsAnError(self):
        with self.assertRaisesRegex(FileNotFoundError, 'does-not-exist.conf'):
            ManagedDomain().readConfig(['/tmp/does-not-exist.conf'])

    def testPercentSignInValue(self):
        cr = ConfigReader()
        cr.setContentList(['[domain]\npasswd=ab%cd%%'])
        cr.open()
        self.assertEqual('ab%cd%%', cr.getRawConfigOf('domain')['DEFAULT']['passwd'])


if __name__ == '__main__':
    unittest.main()
