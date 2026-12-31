#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# Offline tests for the removal of outdated DKIM records in the cleanup
# phase, run against the file-backed mock DNS handler.

import os
import tempfile
import unittest
from unittest import mock

from cryptdomainmgr.cdmconfighandler import ConfigReader
from cryptdomainmgr.cdmcore import ManagedDomain
from cryptdomainmgr.modules.domain.handlermock import mkDNSup

DOMAIN = 'example.org'


class TestDKIMCleanup(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmpdir = tmp.name
        self.store = os.path.join(self.tmpdir, 'mockdns.json')

    def publish(self, *selectors):
        dnsup = mkDNSup({'mockstore': self.store})
        dnsup.addDKIM(DOMAIN, [{'keyname': s, 'v': 'DKIM1', 'k': 'rsa', 'p': 'OLD' + s} for s in selectors])

    def published(self):
        dnsup = mkDNSup({'mockstore': self.store})
        return {r['name'].split('.')[0] for r in dnsup.handler.records}

    def conf(self, domainEntry, sections):
        lines = ['[cdm]', 'statedir=' + os.path.join(self.tmpdir, 'state'),
                 '[domain]', 'handler=mock', 'mockstore=' + self.store,
                 '[domain:' + DOMAIN + ']', domainEntry,
                 '[dkim]', 'handler=openssl', 'keysize=1024']
        for name, entries in sections.items():
            lines += ['[dkim:' + name + ']', 'keylocation=' + os.path.join(self.tmpdir, name)] + entries
        return '\n'.join(lines)

    def cycle(self, domainEntry, sections):
        """Run a full renewal, return the selectors created by it."""
        content = self.conf(domainEntry, sections)
        for phase in ['prepare', 'rollover', 'cleanup']:
            mgr = ManagedDomain()
            mgr.run([], phase, content)
        dkimState = mgr.sh.getSubstate('dkim')
        return {name: dkimState.getSubstate(name).result['keyname'] for name in sections}

    def testKeepsCurrentAndPreviousKeyByDefault(self):
        self.publish('key_1500000001', 'key_1500000003', 'key_1500000002')
        new = self.cycle('dkim.mydkim=auto', {'mydkim': []})
        self.assertEqual({'key_1500000003', new['mydkim']}, self.published())

    def testKeepIsConfigurable(self):
        self.publish('key_1500000001', 'key_1500000002', 'key_1500000003')
        new = self.cycle('dkim.mydkim=auto', {'mydkim': ['keep=3']})
        self.assertEqual({'key_1500000002', 'key_1500000003', new['mydkim']}, self.published())

    def testKeepOneLeavesOnlyCurrentKey(self):
        self.publish('key_1500000001', 'key_1500000002')
        new = self.cycle('dkim.mydkim=auto', {'mydkim': ['keep=1']})
        self.assertEqual({new['mydkim']}, self.published())

    def testForeignSelectorsAreNotTouched(self):
        foreign = {'google', 'key_newsletter', 'key_2_1500000001', 'other_1500000001'}
        self.publish('key_1500000001', *foreign)
        new = self.cycle('dkim.mydkim=auto', {'mydkim': ['keep=1']})
        self.assertEqual(foreign | {new['mydkim']}, self.published())

    def testSectionsWithDifferentBasenamesAreCleanedSeparately(self):
        self.publish('a_1500000001', 'a_1500000002', 'b_1400000001', 'b_1400000002')
        new = self.cycle('dkim.a=auto\ndkim.b=auto', {'a': ['keybasename=a'], 'b': ['keybasename=b']})
        self.assertEqual({'a_1500000002', 'b_1400000002', new['a'], new['b']}, self.published())

    def testSectionsSharingABasenameKeepTheirPreviousKeys(self):
        # selectors do not tell which section they belong to, so the
        # sections sharing a basename share the sum of their keep values
        self.publish('key_1500000001', 'key_1500000002', 'key_1500000003')
        # both keys may be created within the same second, which would
        # result in equal selectors
        with mock.patch('cryptdomainmgr.modules.dkim.handleropenssl.createSelector',
                        side_effect=['key_1600000001', 'key_1600000002']):
            self.cycle('dkim.a=auto\ndkim.b=auto', {'a': [], 'b': []})
        self.assertEqual({'key_1500000002', 'key_1500000003', 'key_1600000001', 'key_1600000002'}, self.published())

    def testDisabledSectionRemovesAllItsKeys(self):
        self.publish('google', 'key_1500000001', 'key_1500000002')
        self.cycle('dkim.mydkim=', {'mydkim': []})
        self.assertEqual({'google'}, self.published())

    def testAddOnlyEntryDeletesNothing(self):
        self.publish('key_1500000001', 'key_1500000002', 'key_1500000003')
        new = self.cycle('dkim.mydkim+=auto', {'mydkim': []})
        self.assertEqual({'key_1500000001', 'key_1500000002', 'key_1500000003', new['mydkim']}, self.published())

    def testUnnamedEntryStillRemovesEverythingButCurrent(self):
        self.publish('google', 'key_1500000001')
        new = self.cycle('dkim=auto:mydkim', {'mydkim': []})
        self.assertEqual({new['mydkim']}, self.published())

    def testInvalidKeepIsRejected(self):
        for value in ['0', '-1', 'all']:
            with self.subTest(value):
                cr = ConfigReader()
                cr.setContentList(['[dkim:mydkim]\nhandler=openssl\nkeep=' + value])
                cr.open()
                with self.assertRaisesRegex(ValueError, 'dkim:mydkim.*keep'):
                    cr.interprete(None)


if __name__ == '__main__':
    unittest.main()
