#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# Offline tests of the mailcow service handler. The API server below behaves
# like data/web/inc/functions.dkim.inc.php and json_api.php of mailcow,
# docker is replaced by a mock. mailcow itself is not tested here.

import http.server
import io
import json
import logging
import os
import stat
import tempfile
import threading
import unittest
from unittest import mock

from cryptography.hazmat.primitives import serialization
from simpleloggerplus import simpleloggerplus as log

from cryptdomainmgr.cdmcore import ManagedDomain
from cryptdomainmgr.cdmstatehandler import StateHandler
from cryptdomainmgr.modules.service import handlermailcow

APIKEY = 'ABCDEF-123456-ABCDEF'


class FakeMailcow(http.server.BaseHTTPRequestHandler):

    def do_POST(self):
        server = self.server
        attr = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        server.requests.append((self.path, attr))
        if server.redirect:
            self.send_response(301)
            self.send_header('Location', server.redirect)
            self.end_headers()
            return
        if APIKEY != self.headers['X-API-Key']:
            return self.answer(401, {'type': 'error', 'msg': 'api access denied for ip 172.22.1.1'})
        if '/api/v1/add/dkim_import' != self.path:
            return self.answer(404, {'type': 'error', 'msg': 'route not found'})
        # mailcow returns the request including the private key
        entry = {'log': ['dkim', 'import', attr]}
        domain, selector = attr['domain'], attr['dkim_selector']
        if server.fail:
            return self.answer(200, [dict(entry, type='danger', msg=['private_key_error', 'bad key'])])
        if domain in server.keys and 1 != int(attr['overwrite_existing']):
            return self.answer(200, [dict(entry, type='danger', msg=['dkim_domain_or_sel_exists', domain])])
        server.keys[domain] = (selector, attr['private_key_file'])
        self.answer(200, [dict(entry, type='success', msg=['dkim_removed', domain]),
                          dict(entry, type='success', msg=['dkim_added', domain])])

    def answer(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def mkContainer(service, project='mailcowdockerized'):
    container = mock.Mock()
    container.labels = {'com.docker.compose.service': service, 'com.docker.compose.project': project}
    container.exec_run.return_value = (0, b'')
    return container


class MailcowTestCase(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.mailcowdir = os.path.join(self.tmp, 'mailcow-dockerized')
        self.ssldir = os.path.join(self.mailcowdir, 'data', 'assets', 'ssl')
        os.makedirs(self.ssldir)

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), FakeMailcow)
        self.server.requests, self.server.keys = [], {}
        self.server.redirect, self.server.fail = '', False
        threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.apiurl = 'http://127.0.0.1:{}'.format(self.server.server_port)

        self.containers = {s: mkContainer(s) for s in ['nginx-mailcow', 'dovecot-mailcow', 'postfix-mailcow', 'acme-mailcow']}
        # another mailcow on the same host must not be touched
        self.other = mkContainer('postfix-mailcow', 'othermailcow')
        self.client = mock.Mock()
        self.client.containers.list.side_effect = lambda **kwargs: [self.other] + list(self.containers.values())
        patcher = mock.patch('docker.DockerClient', return_value=self.client)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.writeConf()

    def writeConf(self, *lines, skip='y', key=APIKEY):
        with open(os.path.join(self.mailcowdir, 'mailcow.conf'), 'w') as f:
            f.write('\n'.join(['# comment', 'MAILCOW_HOSTNAME=mail.example.org', 'DBPASS=topsecret',
                               'HTTPS_PORT=443', 'COMPOSE_PROJECT_NAME=mailcowdockerized',
                               'SKIP_LETS_ENCRYPT=' + skip, 'API_KEY=' + key if key else '#API_KEY='] + list(lines)) + '\n')


class TestMailcowDKIM(MailcowTestCase):

    def run_(self, phase, domains='[domain:example.org]\ndkim.mydkim=auto\n[domain:example.net]\ndkim.mydkim=auto\n[domain:example.com]\nip4=192.0.2.1', extra=''):
        content = '\n'.join([
            '[cdm]', 'statedir=' + self.tmp + '/state',
            '[domain]', 'handler=mock', 'mockstore=' + self.tmp + '/mockdns.json', domains,
            '[dkim:mydkim]', 'handler=openssl', 'keysize=1024', 'keylocation=' + self.tmp + '/keys',
            '[service:mailcow]', 'mailcowdir=' + self.mailcowdir, 'apiurl=' + self.apiurl, extra])
        mgr = ManagedDomain()
        mgr.run([], phase, content)
        return mgr

    def testKeyIsImportedForEveryDomainAtRollover(self):
        self.run_('prepare')
        self.assertEqual([], self.server.requests)
        self.run_('rollover')
        # example.com does not use dkim
        self.assertEqual({'example.org', 'example.net'}, set(self.server.keys))
        with open(os.path.join(self.tmp, 'mockdns.json')) as f:
            dns = f.read()
        for selector, pem in self.server.keys.values():
            self.assertRegex(selector, r'^key_\d+$')
            # the key matches the published record
            public = serialization.load_pem_private_key(pem.encode(), None).public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
            self.assertIn(''.join(public.splitlines()[1:-1]), dns)
            self.assertIn(selector, dns)

    def testNextRolloverReplacesTheKey(self):
        self.server.keys['example.org'] = ('dkim', 'created by mailcow')
        self.run_('prepare')
        self.run_('rollover')
        self.assertRegex(self.server.keys['example.org'][0], r'^key_\d+$')

    def testMailserverIsNotRestartedForDkimOnly(self):
        self.run_('prepare')
        self.run_('rollover')
        self.containers['postfix-mailcow'].restart.assert_not_called()

    def testSecretsAreNotLogged(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        log.logger.addHandler(handler)
        self.addCleanup(log.logger.removeHandler, handler)
        with mock.patch.object(log.logger, 'level', logging.DEBUG):
            log.logger._cache.clear()
            self.run_('prepare')
            self.run_('rollover')
            self.server.fail = True
            self.run_('prepare')
            with self.assertRaises(RuntimeError) as cm:
                self.run_('rollover')
        log.logger._cache.clear()
        output = stream.getvalue() + str(cm.exception)
        self.assertIn('example.org', output)
        for secret in [APIKEY, 'topsecret', 'PRIVATE KEY']:
            self.assertNotIn(secret, output)
        with open(os.path.join(self.tmp, 'state', 'state.json')) as f:
            self.assertNotIn(APIKEY, f.read())

    def testRejectedKeyFailsTheRun(self):
        self.run_('prepare')
        self.server.fail = True
        with self.assertRaisesRegex(RuntimeError, 'example.*private_key_error'):
            self.run_('rollover')

    def testDeniedAccessIsReportedAndNotRepeated(self):
        # mailcow bans the address after several failures
        self.run_('prepare')
        self.writeConf(key='WRONG')
        with self.assertRaisesRegex(RuntimeError, 'api access denied for ip 172.22.1.1'):
            self.run_('rollover')
        self.assertEqual(1, len(self.server.requests))

    def testKeyIsNotSentToARedirectTarget(self):
        self.run_('prepare')
        self.server.redirect = self.apiurl + '/other'
        with self.assertRaisesRegex(RuntimeError, 'redirect'):
            self.run_('rollover')
        self.assertEqual(1, len(self.server.requests))

    def testApiKeyFile(self):
        self.writeConf(key='')
        keyfile = os.path.join(self.tmp, 'apikey')
        with open(keyfile, 'w') as f:
            f.write(APIKEY + '\n')
        self.run_('prepare', extra='apikeyfile=' + keyfile)
        self.run_('rollover', extra='apikeyfile=' + keyfile)
        self.assertIn('example.org', self.server.keys)

    def testMissingApiKeyFailsInPrepare(self):
        self.writeConf(key='')
        with self.assertRaisesRegex(RuntimeError, 'API_KEY'):
            self.run_('prepare')

    def testMissingMailcowFailsInPrepare(self):
        self.mailcowdir = os.path.join(self.tmp, 'typo')
        with self.assertRaisesRegex(RuntimeError, 'typo'):
            self.run_('prepare')

    def testTwoKeysForOneDomainFailInPrepare(self):
        # mailcow signs with one key per domain
        second = '\n[dkim:second]\nhandler=openssl\nkeysize=1024\nkeybasename=second\nkeylocation=' + self.tmp + '/keys2'
        with self.assertRaisesRegex(RuntimeError, 'example.org'):
            self.run_('prepare', '[domain:example.org]\ndkim.mydkim=auto\ndkim.second=auto' + second)

    def testUnusedDkimNeedsNoApi(self):
        self.writeConf(key='')
        self.run_('prepare', '[domain:example.org]\nip4=192.0.2.1')
        self.run_('rollover', '[domain:example.org]\nip4=192.0.2.1')
        self.assertEqual([], self.server.requests)


class TestMailcowCert(MailcowTestCase):

    def setUp(self):
        super().setUp()
        self.state = StateHandler()
        self.mkCert('mail')
        self.serviceConfig = dict(handlermailcow.defaultConfig, cert=['mail'], dkim=[], mailcowdir=self.mailcowdir)
        self.config = {'domain': {}, 'dkim': {}, 'cert': {'mail': {}}}
        self.serviceState = self.state.getSubstate('service').getSubstate('mailcow')

    def mkCert(self, name):
        result = {'san': ['mail.example.org']}
        for k in ['fullchainfile', 'chainfile', 'certfile', 'keyfile']:
            result[k] = os.path.join(self.tmp, name + k)
            with open(result[k], 'w') as f:
                f.write('{} of {}'.format(k, name))
        self.state.getSubstate('cert').getSubstate(name).registerResult(result)

    def rollover(self):
        handlermailcow.rollover(self.serviceConfig, self.serviceState, self.state, self.config)

    def content(self, name):
        with open(os.path.join(self.ssldir, name)) as f:
            return f.read()

    def testCertificateIsDeployed(self):
        self.rollover()
        self.assertEqual('fullchainfile of mail', self.content('cert.pem'))
        self.assertEqual('keyfile of mail', self.content('key.pem'))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(os.path.join(self.ssldir, 'key.pem')).st_mode))
        self.assertEqual(['cert.pem', 'key.pem'], sorted(os.listdir(self.ssldir)))
        self.assertTrue(self.serviceState.isDone())

    def testLinkTargetIsNotOverwritten(self):
        # e.g. key.pem linked to the files of certbot
        foreign = os.path.join(self.tmp, 'privkey.pem')
        with open(foreign, 'w') as f:
            f.write('foreign')
        os.symlink(foreign, os.path.join(self.ssldir, 'key.pem'))
        self.rollover()
        with open(foreign) as f:
            self.assertEqual('foreign', f.read())
        self.assertEqual('keyfile of mail', self.content('key.pem'))

    def testContainersUseTheNewCertificate(self):
        self.rollover()
        self.assertIn('reload', str(self.containers['nginx-mailcow'].exec_run.call_args))
        self.containers['nginx-mailcow'].restart.assert_not_called()
        self.containers['dovecot-mailcow'].restart.assert_called_once()
        self.containers['postfix-mailcow'].restart.assert_called_once()
        self.containers['acme-mailcow'].restart.assert_not_called()
        self.other.restart.assert_not_called()

    def testNginxIsRestartedIfReloadFails(self):
        self.containers['nginx-mailcow'].exec_run.return_value = (1, b'failed')
        self.rollover()
        self.containers['nginx-mailcow'].restart.assert_called_once()

    def testMissingContainerFails(self):
        del self.containers['postfix-mailcow']
        with self.assertRaisesRegex(RuntimeError, 'postfix-mailcow'):
            self.rollover()
        self.assertFalse(self.serviceState.isDone())

    def testReloadCanBeDisabled(self):
        self.serviceConfig['reload'] = 'false'
        self.rollover()
        self.client.containers.list.assert_not_called()
        self.assertEqual('fullchainfile of mail', self.content('cert.pem'))

    def testMailcowMustNotManageTheCertificate(self):
        # its acme container would replace our certificate
        for skip in ['n', '']:
            self.writeConf(skip=skip)
            for phase in [handlermailcow.prepare, handlermailcow.rollover]:
                with self.subTest(skip=skip, phase=phase.__name__):
                    with self.assertRaisesRegex(RuntimeError, 'SKIP_LETS_ENCRYPT'):
                        phase(self.serviceConfig, self.serviceState, self.state, self.config)
        self.assertEqual([], os.listdir(self.ssldir))

    def testSkipLetsEncryptSpellings(self):
        for skip in ['y', 'Y', 'yes', 'YES', '"y"']:
            self.writeConf(skip=skip)
            handlermailcow.prepare(self.serviceConfig, self.serviceState, self.state, self.config)

    def testMailcowUsesOneCertificate(self):
        self.mkCert('web')
        self.serviceConfig['cert'] = ['mail', 'web']
        with self.assertRaisesRegex(RuntimeError, 'cert='):
            handlermailcow.prepare(self.serviceConfig, self.serviceState, self.state, self.config)

    def testWaitsForTheCertificate(self):
        self.serviceConfig['requires'] = {'cert': {'mail'}}
        self.rollover()
        self.assertFalse(self.serviceState.isDone())
        self.assertEqual([], os.listdir(self.ssldir))

    def testApiUrlFromMailcowConf(self):
        conf = handlermailcow.readMailcowConf(self.mailcowdir)
        self.assertEqual('https://mail.example.org:443', handlermailcow.getApiUrl(self.serviceConfig, conf))
        self.serviceConfig['apiurl'] = 'http://127.0.0.1:8080/'
        self.assertEqual('http://127.0.0.1:8080', handlermailcow.getApiUrl(self.serviceConfig, conf))


if "__main__" == __name__:
    unittest.main()
