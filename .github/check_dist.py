"""Refuse to publish packages containing credentials or files unknown to git.

Usage: python .github/check_dist.py dist/*
"""
import re
import subprocess
import sys
import tarfile
import zipfile

SUSPICIOUS = re.compile(r'passw|cred|secret|private|\.(enc|key|pem|env)$', re.IGNORECASE)
GENERATED = re.compile(r'^PKG-INFO$|^[^/]+\.dist-info/')


def fileNames(archive):
    if archive.endswith('.whl'):
        with zipfile.ZipFile(archive) as z:
            return [n for n in z.namelist() if not n.endswith('/')]
    with tarfile.open(archive) as t:
        # sdist: strip the directory <name>-<version>/
        return [m.name.split('/', 1)[1] for m in t if not m.isdir()]


def main(archives):
    tracked = set(subprocess.check_output(['git', 'ls-files'], text=True).splitlines())
    problems = []
    for archive in archives:
        names = [n for n in fileNames(archive) if not GENERATED.search(n)]
        problems += ['{}: {} looks like a credentials file'.format(archive, n) for n in names if SUSPICIOUS.search(n)]
        problems += ['{}: {} is not tracked by git'.format(archive, n) for n in names if n not in tracked]
        print('{}: {} files checked'.format(archive, len(names)))
    if not archives:
        problems.append('no packages given')
    print('\n'.join(problems))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
