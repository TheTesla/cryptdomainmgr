#!/usr/bin/env python
# -*- encoding: UTF8 -*-

#######################################################################
#
#    Copyright (c) 2018 Stefan Helmert <stefan.helmert@t-online.de>
#
#######################################################################

import contextlib
import fcntl
import importlib
import os
import time
import traceback
from cryptdomainmgr.cdmconfighandler import ConfigReader
from cryptdomainmgr.cdmstatehandler import StateHandler
from cryptdomainmgr.modules.common.cdmfilehelper import makeDir
#from cryptdomainmgr.modules.common.cdmconfighelper import getStateDir
from simpleloggerplus import simpleloggerplus as log

def getNextPhase(currentPhase):
    if 'prepare' == currentPhase:
        return 'rollover'
    if 'rollover' == currentPhase:
        return 'cleanup'
    return 'prepare'

def getCurrentPhase(state, forcePhase='next'):
    if 'next' != str(forcePhase):
        return forcePhase
    if 'nextphase' in state.result:
        return state.result['nextphase']
    return 'prepare'

# maybe ToDo: readConfig() -> addConfig() + setConfig()
# run() with explicit parameter to overwrite config
# option to mix config files and config content in the priority list
# INFO about config files and content read
@contextlib.contextmanager
def exclusiveRun(statedir):
    """Refuse to run in parallel with another process using the statedir."""
    makeDir(statedir)
    with open(os.path.join(statedir, 'lock'), 'w') as lockfile:
        try:
            fcntl.flock(lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('another cryptdomainmgr run is using {}'.format(statedir)) from None
        yield

class ManagedDomain:
    def __init__(self):
        self.cr = ConfigReader()
        self.sh = StateHandler()

    def readConfig(self, confFiles=[], confContent=''):
        self.cr.setFilenames(confFiles)
        self.cr.setContentList(confContent)
        self.cr.open()
        if 'cdm' not in self.cr.cp:
            self.cr.cp['cdm'] = {}
        self.cr.interprete(self.sh)
        self.sh.registerConfig(self.cr.config['cdm'])

    def run(self, confFile=None, forcePhase='next', confContent=''):
        currentPhase = 'unknown'
        startTime = time.time()
        try:
            if confFile is not None or 0 < len(confContent):
                self.readConfig(confFile, confContent)
            cdmConfig = self.sh.config['DEFAULT']
            with exclusiveRun(cdmConfig['statedir']):
                self.sh.load()
                self.sh.resetOpStateRecursive()
                currentPhase = getCurrentPhase(self.sh, forcePhase)
                cdmState = self.sh.getSubstate('cdm')
                if 'update' != currentPhase:
                    remaining = cdmState.result.get('lastrun', 0) + int(cdmConfig.get('mininterval', 0)) - startTime
                    if 0 < remaining:
                        log.info('Skipping phase {}: mininterval not reached, {:.0f} s remaining'.format(currentPhase, remaining))
                        return
                log.info('Running phase: {}'.format(currentPhase))
                runPhase(self.cr, self.sh, currentPhase)
                if 'update' != currentPhase:
                    cdmState.registerResult({'lastrun': int(time.time())})
                nextphase = getNextPhase(currentPhase)
                self.sh.registerResult({'nextphase': nextphase})
                # only a successful phase changes the state file, so --next
                # repeats a failed one
                self.sh.save()
        except Exception:
            # failure summary with all debug information: exception with
            # traceback and the full state tree including results
            log.error('\n'.join(
                ['Run FAILED: phase={}, duration={:.1f}s'.format(currentPhase, time.time() - startTime),
                 'Exception traceback:',
                 traceback.format_exc(),
                 'Detailed state at failure:'] + stateSummaryLines(self.sh, includeResults=True)))
            raise
        # compact success summary: phase, duration, section opstates
        log.info('\n'.join(
            ['Run summary: phase={} finished successfully, duration={:.1f}s'.format(currentPhase, time.time() - startTime),
             '  Sections:'] + stateSummaryLines(self.sh)))


def runPhase(cr, sh, phase):
    sh.setOpStateRunning()
    modules = {secName: importlib.import_module('cryptdomainmgr.modules.{}.main'.format(secName)) for secName in cr.sections}
    modules = {k: v for k, v in modules.items() if hasattr(v, phase)}
    # repeat until no section makes progress anymore: a section may wait
    # for the result of another one
    before = None
    while before != stateSummaryLines(sh):
        before = stateSummaryLines(sh)
        for module in modules.values():
            getattr(module, phase)(cr.config, sh)
    unfinished = ['{}/{}'.format(modName, secName) for modName in modules
                  for secName, secState in sh.getSubstate(modName).substate.items()
                  if secState.opstate in ('waiting', 'running')]
    if 0 < len(unfinished):
        raise RuntimeError('unfinished sections, maybe a referenced section does not exist: {}'.format(', '.join(unfinished)))
    sh.setOpStateDone()


def stateSummaryLines(sh, includeResults=False):
    """One line per module/section with its opstate, e.g. 'cert/mycert = done'.

    With includeResults the section results (certificate paths, DKIM
    selectors, ...) are appended - used in the failure summary."""
    lines = []

    def walk(state, path, depth):
        line = '{}{} = {}'.format('  ' * (depth + 1), path, state.opstate)
        if includeResults and 0 < len(state.result):
            line += ', result={}'.format(state.result)
        lines.append(line)
        for k, v in state.substate.items():
            walk(v, path + '/' + k, depth + 1)

    for modName, modState in sh.substate.items():
        walk(modState, modName, 0)
    return lines
