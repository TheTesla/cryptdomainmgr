#!/usr/bin/env python
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

import configparser
import io
import os
from simpleloggerplus import simpleloggerplus as log

class ConfigReader:
    def __init__(self):
        self.cp = configparser.ConfigParser(interpolation=None)
        self.filenameList = []
        self.contentList = []
        self.config = {}

    def setContentList(self, contentList):
        if contentList is None:
            return
        if type(contentList) is str:
            contentList = [contentList]
        self.contentList = contentList

    def setFilenames(self, filenames):
        if filenames is None:
            return
        if type(filenames) is str:
            filenames = [filenames]
        self.filenameList = filenames

    def addFilenames(self, filenames):
        if filenames is None:
            return
        if type(filenames) is str:
            filenames = [filenames]
        self.filenameList.extend(filenames)

    def open(self):
        # no interpolation: % is an ordinary character, e.g. in passwords
        self.cp = configparser.ConfigParser(interpolation=None)
        for filename in self.filenameList:
            if os.path.isdir(filename):
                log.warn('Ignoring directory {} in the list of config files'.format(filename))
                continue
            with open(filename) as f:
                self.cp.read_file(f)
        for e in self.contentList:
            tmp = io.BytesIO(e.encode('utf8'))
            self.cp.read_file(io.TextIOWrapper(tmp))

    def getRawConfigOf(self, getSection, domainOldStyle=False):
        return getConfigOf(getSection, self.cp, domainOldStyle)

    def updateConfig(self, config):
        self.config.update(config)

    def interprete(self, sh):
        self.sections = sorted(getSections(self.cp), key=modulePriority)
        log.info('Interpreting config sections')
        for secName in self.sections:
            log.info('  - {}'.format(secName))
            handler = __import__('cryptdomainmgr.modules.'+str(secName)+'.confighandler', fromlist=('cryptdomainmgr','modules'))
            handler.interpreteConfig(self, sh)
        log.debug(self.config)

# a module may need results of the modules before it
MODULEORDER = ['dhparam', 'cert', 'dkim', 'domain', 'service', 'cdm']

def modulePriority(module):
    return (MODULEORDER.index(module) if module in MODULEORDER else len(MODULEORDER), module)

def getSections(config):
    return set([k.split(':')[0] for k, v in config.items() if k != 'DEFAULT'])


def getConfigOf(getSection, config, domainOldStyle=False):
    resConfig = {}
    for name, content in config.items():
        section = name.split(':')
        if getSection != section[0]:
            if domainOldStyle is True:
                if '.' not in section[0]: # fallback if not domain:example.de but example.de
                    continue
            else:
                continue
        if 2 == len(section):
            secName = section[1]
        else:
            secName = 'DEFAULT'
            if domainOldStyle is True:
                if '.' in section[0]:
                    secName = section[0] # fallback if not domain:example.de but example.de
        resConfig[secName] = dict({str(k): str(v) for k, v in content.items()})
    return resConfig

