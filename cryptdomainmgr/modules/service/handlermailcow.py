#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2026 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

# mailcow service handler (https://mailcow.email): copies the certificate
# to the directory shared by the mailcow containers and makes them use it,
# imports the dkim keys using the mailcow API.

import json
import os
import time
import urllib.error
import urllib.request
from simpleloggerplus import simpleloggerplus as log
from cryptdomainmgr.modules.common.cdmstatehelper import isReady
from cryptdomainmgr.modules.common.cdmfilehelper import replaceFile
from cryptdomainmgr.modules.service.servicehelper import getDKIMDomains

import docker

defaultConfig = {'depends': 'cert, dkim', 'cert': 'auto', 'dkim': 'auto', 'reload': 'true',
                 'mailcowdir': '/opt/mailcow-dockerized', 'apiurl': 'auto', 'apikeyfile': '',
                 'dockersock': 'unix://var/run/docker.sock'}

# seconds to wait for nginx, it may just be loading the new certificate
APIRETRYTIME = 15


def readMailcowConf(mailcowdir):
    """Settings of mailcow.conf. Contains passwords: do not log it."""
    filename = os.path.join(mailcowdir, 'mailcow.conf')
    try:
        with open(filename) as f:
            lines = [line.strip() for line in f]
    except OSError as e:
        raise RuntimeError('can not read {}, check mailcowdir: {}'.format(filename, e.strerror)) from None
    conf = {}
    for line in lines:
        if '=' in line and not line.startswith('#'):
            key, value = line.split('=', 1)
            conf[key.strip()] = value.strip().strip('"\'')
    return conf


def getApiUrl(serviceConfig, conf):
    if 'auto' != serviceConfig['apiurl']:
        return serviceConfig['apiurl'].rstrip('/')
    return 'https://{}:{}'.format(conf['MAILCOW_HOSTNAME'], conf.get('HTTPS_PORT') or 443)


def getApiKey(serviceConfig, conf):
    if 0 < len(serviceConfig['apikeyfile']):
        with open(serviceConfig['apikeyfile']) as f:
            return f.read().strip()
    return conf.get('API_KEY', '')


def getDKIMSections(serviceConfig, config):
    """The dkim section of every domain to sign for."""
    dkimSections = {}
    for dkimSecName in serviceConfig['dkim']:
        for domain in getDKIMDomains(config, dkimSecName):
            if domain in dkimSections:
                raise RuntimeError('mailcow supports one dkim key per domain, {} uses the sections {} and {}: select one with dkim='
                                   .format(domain, dkimSections[domain], dkimSecName))
            dkimSections[domain] = dkimSecName
    return dkimSections


def checkConfig(serviceConfig, config):
    """Find problems before anything is changed. Returns mailcow.conf."""
    conf = readMailcowConf(serviceConfig['mailcowdir'])
    if 1 < len(serviceConfig['cert']):
        raise RuntimeError('mailcow uses one certificate for all services, select one of the sections {} with cert='
                           .format(', '.join(serviceConfig['cert'])))
    if 0 < len(serviceConfig['cert']) and conf.get('SKIP_LETS_ENCRYPT', '').lower() not in ('y', 'yes'):
        raise RuntimeError('mailcow would replace the certificate by its own one: set SKIP_LETS_ENCRYPT=y in mailcow.conf and run "docker compose up -d"')
    if 0 < len(getDKIMSections(serviceConfig, config)) and 0 == len(getApiKey(serviceConfig, conf)):
        raise RuntimeError('importing dkim keys needs the mailcow API: set API_KEY and API_ALLOW_FROM in mailcow.conf or use apikeyfile=')
    return conf


def deployCert(certName, state, mailcowdir):
    result = state.getSubstate('cert').getSubstate(certName).result
    if 'fullchainfile' not in result:
        raise RuntimeError('cert section "{}" has no certificate'.format(certName))
    for key, name, mode in [('fullchainfile', 'cert.pem', 0o644), ('keyfile', 'key.pem', 0o600)]:
        dest = os.path.join(mailcowdir, 'data', 'assets', 'ssl', name)
        replaceFile(result[key], dest, mode)
        log.info('  {} -> {}'.format(result[key], dest))


def reloadContainers(dockersock, project):
    """Make the containers use the new certificate, the same way as the acme
    container of mailcow does it."""
    client = docker.DockerClient(base_url=dockersock)
    containers = {c.labels.get('com.docker.compose.service'): c for c in client.containers.list()
                  if project == c.labels.get('com.docker.compose.project')}
    names = ['nginx-mailcow', 'dovecot-mailcow', 'postfix-mailcow']
    missing = [name for name in names if name not in containers]
    if 0 < len(missing):
        raise RuntimeError('containers of the project "{}" not running: {}'.format(project, ', '.join(missing)))
    for name in names:
        if 'nginx-mailcow' == name and 0 == containers[name].exec_run(['nginx', '-s', 'reload'])[0]:
            log.info('  -> {} reload'.format(name))
            continue
        log.info('  -> {} restart'.format(name))
        containers[name].restart()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    # a redirected request would send the API key to another address
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def getMessages(data):
    """Type and message of the entries of an API response. The response
    contains the request including the private key: do not log it."""
    entries = data if type(data) is list else [data]
    return [(e.get('type'), e.get('msg')) for e in entries if type(e) is dict]


def callApi(url, apikey, data):
    """POST to the mailcow API, returns the messages."""
    request = urllib.request.Request(url, json.dumps(data).encode(),
                                     {'X-API-Key': apikey, 'Content-Type': 'application/json'})
    opener = urllib.request.build_opener(NoRedirect)
    end = time.monotonic() + APIRETRYTIME
    while True:
        try:
            with opener.open(request, timeout=30) as response:
                body = response.read()
            break
        except urllib.error.HTTPError as e:
            # not repeated: mailcow bans addresses after failed logins
            if e.code in (301, 302, 303, 307, 308):
                raise RuntimeError('{} is a redirect to {}, set apiurl='.format(url, e.headers.get('Location'))) from None
            body = e.read()
            try:
                messages = getMessages(json.loads(body))
            except ValueError:
                messages = []
            raise RuntimeError('{} failed: HTTP status {} {}'.format(url, e.code, messages)) from None
        except urllib.error.URLError as e:
            if end < time.monotonic():
                raise RuntimeError('{} not reachable: {}'.format(url, e.reason)) from None
            time.sleep(1)
    try:
        return getMessages(json.loads(body))
    except ValueError:
        raise RuntimeError('{} did not answer with JSON, is this mailcow?'.format(url)) from None


def importDKIM(domain, dkimResult, url, apikey):
    with open(dkimResult['keyfile']) as f:
        key = f.read()
    messages = callApi(url + '/api/v1/add/dkim_import', apikey,
                       {'domain': domain, 'dkim_selector': dkimResult['keyname'],
                        'private_key_file': key, 'overwrite_existing': 1})
    if 0 == len(messages) or any('success' != msgType for msgType, _ in messages):
        raise RuntimeError('mailcow did not accept the dkim key of {}: {}'.format(domain, messages))
    log.info('  signing domain {} with selector {}'.format(domain, dkimResult['keyname']))


def prepare(serviceConfig, serviceState, state, config):
    checkConfig(serviceConfig, config)
    serviceState.setOpStateDone()

def rollover(serviceConfig, serviceState, state, config):
    serviceState.setOpStateWaiting()
    if not isReady(serviceConfig, state, ['cert', 'dkim']):
        return
    serviceState.setOpStateRunning()
    conf = checkConfig(serviceConfig, config)
    # the certificate first, the API may be reachable only with the new one
    for certName in serviceConfig['cert']:
        deployCert(certName, state, serviceConfig['mailcowdir'])
        if 'true' == str(serviceConfig['reload']):
            reloadContainers(serviceConfig['dockersock'], conf.get('COMPOSE_PROJECT_NAME') or 'mailcowdockerized')
        else:
            log.info('  -> mailcow reload disabled by config')
    for domain, dkimSecName in getDKIMSections(serviceConfig, config).items():
        importDKIM(domain, state.getSubstate('dkim').getSubstate(dkimSecName).result,
                   getApiUrl(serviceConfig, conf), getApiKey(serviceConfig, conf))
    serviceState.setOpStateDone()

def cleanup(serviceConfig, serviceState, state):
    serviceState.setOpStateDone()
