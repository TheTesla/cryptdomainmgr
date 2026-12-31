#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# references between config sections, especially the auto keyword

import os
import tempfile
import unittest
from unittest import mock

from cryptdomainmgr.cdmconfighandler import ConfigReader
from cryptdomainmgr.cdmcore import ManagedDomain
from cryptdomainmgr.modules.dkim import handlerrspamd as dkimrspamd
from cryptdomainmgr.modules.domain.handlermock import mkDNSup
from cryptdomainmgr.modules.service import servicehelper


def interprete(content):
    cr = ConfigReader()
    cr.setContentList([content])
    cr.open()
    cr.interprete(None)
    return cr.config

CERTS = '\n[cert:a]\nemail=x\n[cert:b]\nemail=x\n'


class TestReferences(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmpdir = tmp.name

    def path(self, *names):
        return os.path.join(self.tmpdir, *names)

    def run_(self, phase, content):
        mgr = ManagedDomain()
        mgr.run([], phase, '[cdm]\nstatedir={}\n[domain]\nhandler=mock\nmockstore={}\n{}'.format(
            self.path('state'), self.path('dns.json'), content))
        return mgr

    def testServiceCertAutoWaitsForAllCertSections(self):
        service = interprete('[service:apache2]' + CERTS)['service']['apache2']
        self.assertEqual(['a', 'b'], service['cert'])
        self.assertEqual({'a', 'b'}, service['requires']['cert'])

    def testAutoIgnoresSectionsWithoutHandler(self):
        config = interprete('[cdm]\n[service:apache2]\n[dhparam:used]\nhandler=openssl\n[dhparam:unused]')
        self.assertEqual(['used'], config['service']['apache2']['dhparam'])
        self.assertEqual(['used'], config['cdm']['DEFAULT']['requires']['dhparam'])

    def testCdmUnknownReferenceIsReported(self):
        self.assertEqual(['typo'], interprete('[cdm]\ncert=typo')['cdm']['DEFAULT']['requires']['cert'])

    def testDomainCertAuto(self):
        config = interprete('[domain:example.org]\ncert=auto' + CERTS)
        self.assertEqual(['a', 'b'], config['domain']['example.org']['cert'])

    def testDomainCertAutoIgnoresInheritanceGroups(self):
        config = interprete('[domain:example.org]\ncert=auto\n[cert:group]\nemail=x\n[cert:a]\ninherit=cert:group')
        self.assertEqual(['a'], config['domain']['example.org']['cert'])

    def testUnknownDkimSectionIsRejected(self):
        with self.assertRaisesRegex(ValueError, 'dkim:typo'):
            interprete('[domain:example.org]\nhandler=mock\ndkim.typo=auto\n[dkim:mydkim]\nhandler=openssl')

    def caa(self):
        return sorted(r['content'] for r in mkDNSup({'mockstore': self.path('dns.json')}).handler.records if 'CAA' == r['type'])

    def testCaaAuto(self):
        self.run_('update', '[domain:example.org]\ncert=a,b\ncaa=auto' + CERTS)
        self.assertEqual(['0 issue "letsencrypt.org"'], self.caa())

    def testCaaAutoWithExplicitCertValue(self):
        self.run_('update', '[domain:example.org]\ncert=a\ncaa=auto\n[cert:a]\nca=https://ca.example/dir\ncaa=0 issue ca.example')
        self.assertEqual(['0 issue "ca.example"'], self.caa())

    def testCaaAutoWithUnknownCaKeepsExistingRecords(self):
        self.run_('update', '[domain:example.org]\ncaa=0 issue old.example')
        self.run_('update', '[domain:example.org]\ncert=a\ncaa=auto\n[cert:a]\nca=https://ca.example/dir')
        self.assertEqual(['0 issue "old.example"'], self.caa())

    def dkimSection(self, name):
        return '[dkim:{0}]\nhandler=openssl\nkeysize=1024\nkeybasename={0}\nkeylocation={1}\n'.format(name, self.path(name))

    def testRspamdDkimAuto(self):
        conf = '[domain:example.org]\ndkim.a=auto\n' + self.dkimSection('a') + '[service:rspamd]\nreload=false\nsigningconfdestinationfile=' + self.path('sign.conf')
        self.run_('prepare', conf)
        mgr = self.run_('rollover', conf)
        with open(self.path('sign.conf')) as f:
            self.assertIn(mgr.sh.getSubstate('dkim').getSubstate('a').result['keyname'], f.read())

    def testRspamdWithoutDkimSectionOnlyReloads(self):
        with mock.patch('cryptdomainmgr.modules.service.handlerrspamd.reloadService') as reloadService:
            self.run_('rollover', '[service:rspamd]\nsigningconfdestinationfile=' + self.path('sign.conf'))
        reloadService.assert_called_once_with('rspamd')
        self.assertFalse(os.path.exists(self.path('sign.conf')))

    def testOpendkimServesAllReferencedDkimSections(self):
        conf = ('[domain:example.org]\ndkim.a=auto\n[domain:example.net]\ndkim.b=auto\n' + self.dkimSection('a') + self.dkimSection('b')
                + '[service:opendkim]\nreload=false\nkeytablefile={}\nsigningtablefile={}'.format(self.path('KeyTable'), self.path('SigningTable')))
        self.run_('prepare', conf)
        self.run_('rollover', conf)
        with open(self.path('SigningTable')) as f:
            self.assertEqual({'*@example.org', '*@example.net'}, {l.split()[0] for l in f})

    def testSelectorsOfOneRunAreUnique(self):
        conf = '[domain:example.org]\ndkim.a=auto\ndkim.b=auto\n' + (self.dkimSection('a') + self.dkimSection('b')).replace('keybasename=b', 'keybasename=a')
        with mock.patch('cryptdomainmgr.modules.dkim.handleropenssl.time.time', return_value=1600000000):
            mgr = self.run_('prepare', conf)
        dkimState = mgr.sh.getSubstate('dkim')
        self.assertEqual({'a_1600000000', 'a_1600000001'}, {dkimState.getSubstate(n).result['keyname'] for n in 'ab'})


class TestErrorsAreRaised(unittest.TestCase):

    def testRspamdKeyDeployment(self):
        state = mock.Mock(result={'keyfile': '/nonexistent/key'})
        error = dkimrspamd.CalledProcessError(1, 'cp')
        with mock.patch.object(dkimrspamd, 'check_output', side_effect=error):
            with self.assertRaises(dkimrspamd.CalledProcessError):
                dkimrspamd.copyDKIM({'keylocation': '/nonexistent', 'keyname': 'k'}, state)

    def testServiceReload(self):
        with mock.patch.object(servicehelper, 'check_output', side_effect=OSError('no systemctl')):
            with self.assertRaisesRegex(RuntimeError, 'reload.*rspamd'):
                servicehelper.reloadService('rspamd')


if __name__ == '__main__':
    unittest.main()
