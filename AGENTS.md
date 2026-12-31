# Notes for AI coding agents

Read this before changing code. It lists what is easy to get wrong here; how things work is described in `docs/` (start with `docs/architecture.md`, `docs/config.md`, `docs/testing.md`). `cryptdomainmgr/README.md` and the `example*.conf` in the repo root are old, do not take them as reference.

## Safety

* **The tests change real DNS records if `test_inwxcreds.conf` exists in the working directory.** Check that first. Run the full suite in a copy without the ignored files:

  ```bash
  d=$(mktemp -d); git ls-files -co --exclude-standard | tar -c -T - | tar -x -C "$d"
  cd "$d" && python -m unittest discover
  ```

* Never print, copy or commit `*inwxcreds.conf`. Careful with `cat exampleconf/*` and recursive `grep`: the ignored credential files are there, too.
* Do not run phases against real domains, INWX or the LetsEncrypt production CA without being asked. Use `handler=mock` with its own `mockstore=` for DNS and pebble for ACME.
* `test/livecycle/phase.sh` changes real DNS records, except for `check`. Start it only if the user asked for it.
* Service handlers and the rspamd dkim handler call `sudo` (reload services, change owners). Put a stub `sudo` first in `PATH` when trying them out.

## Commands

* Use the Python of the project environment (`.venv`), the system Python lacks the dependencies.
* `python -m unittest discover`, `ruff check .`, `mkdocs build --strict`, `poetry check`
* The pebble tests are skipped without the pebble binary. Skipped is not passed: say so.
* `build/`, `dist/`, `site/` and `*.egg-info` are ignored build output, not source.
* Dependencies are listed in `pyproject.toml` **and** `requirements.txt`. The minimum versions are tested ones, older versions of dnsuptools and simpleloggerplus are broken. Update `poetry.lock`, too.

## Configuration

* Comments need their own line. In `key=value  # text` the text becomes part of the value.
* `%` is an ordinary character (no interpolation).
* `--config-content`: two spaces are a line break.
* Values are strings unless the `confighandler.py` of the module converts them.
* `[cert]`, `[dkim]`, ... are stored as section `DEFAULT`, they hold defaults and are not processed.
* Precedence, lowest first: handler defaults, `[module]`, `inherit=` parents, own keys. `processConfig()` applies them in several steps, so check the result with a test.
* `auto` has to be resolved against the sections of the **referenced** module (`resolveAuto()`), not against those of the referencing one.

Entries of a domain section look alike but differ, see `docs/handlers/dkim.md`:

| entry | adds | cleanup removes |
|---|---|---|
| `dkim.mydkim=auto` | key of `[dkim:mydkim]` | outdated keys of this section, according to `keep` |
| `dkim.mydkim+=auto` | the same | nothing |
| `dkim.mydkim=` | nothing | all keys of this section |
| `dkim=auto:mydkim` | the same | every other DKIM record of the domain |

The general rule: `=` replaces, `+=` only adds, `-=` only deletes.

## Phases and state

* The order is prepare, rollover, cleanup, with days between them because of DNS caches and mails in transit. New records are published in prepare **before** the key is used, old ones removed in cleanup **after** nobody uses them. Never merge or reorder these steps.
* Within a phase the modules are called repeatedly until nothing changes. A handler must therefore cope with several calls: set `waiting` and return if a dependency is not done, set `done` at the end.
* A section left `waiting` or `running` fails the run. A handler with nothing to do has to set `done`.
* Dependencies work by `depends`, `requires` and `isReady()`. `isReady()` is true if nothing is required, so an empty `requires` silently disables the waiting.
* `registerResult()` and `registerConfig()` replace the whole dict, they do not merge.
* State is saved as JSON between the phases, which are separate processes: no sets, bytes or objects, and old state files must stay readable.
* `state.json` contains absolute paths, including its own `statedir`. For experiments with a copied state directory replace them, otherwise the original is overwritten.
* Errors must be raised. A logged error in a run which reports success is a bug: the next phase would remove records or files still in use.

## Certificates and keys

* prepare reuses a valid certificate. "Nothing happened" is the normal case, `extraflags=-x` forces a renewal.
* A renewal creates a new private key unless `keyrenew=false`. TLSA records for the new key must be published before it is deployed.
* Create private keys with `openPrivate()`/`copyPrivate()` (mode 0600), not with `open()` and a later `chmod`.
* Remove only files whose name matches the pattern written by this program. Destinations may contain files of others.
* `*.example.org` becomes the directory `_wildcard.example.org` (`domainDirName()`). A wildcard and its base domain use the same `_acme-challenge` name, which needs both tokens at once.

## DKIM selectors

* `<keybasename>_<unixtime>` is the creation time, not the time the key was put into use or replaced.
* `keep=2` is a number of keys, `keep=14d` a time counted from the creation of the **replacing** key. Counting from the creation of the key itself would remove a long used key right after its replacement.
* Selectors do not tell the section. Sections with the same `keybasename` share their keys, see `getOutdatedSelectors()`.
* Two keys can be created within the same second (`makeSelectorUnique()`), also in tests.

## mailcow

* The answer of the mailcow API to `add/dkim_import` contains the private key, `mailcow.conf` contains passwords. Log only what `getMessages()` returns.
* Never repeat a request the API denied: mailcow bans the address after some failures.
* The acme container of mailcow treats every LetsEncrypt certificate as its own one and replaces it, unless `SKIP_LETS_ENCRYPT=y` is set.
* The tests imitate the API as of December 2026 (`data/web/inc/functions.dkim.inc.php`), they do not run mailcow.

## Before you claim something

* Check all spellings (`auto`, explicit name, not configured) before describing "the behaviour". Several wrong statements about this project came from testing one of them and generalizing.
* The order of sets changes between runs. Repeat order dependent experiments with different `PYTHONHASHSEED`.
* Check that the step you want to observe really happened: an unchanged file after a failed run proves nothing.
* Write the failing test first. The offline tests with `handler=mock` (`test/modules/domain/test_dkimcleanup.py`, `test/test_run.py`) are good templates.
* State what was not tested: INWX, LetsEncrypt, rspamd, mailcow, the docker image and the GitHub workflows can not be checked offline.

## Conventions

* Code, comments, docs and commit messages are in English.
* Update `docs/` with every change of options or behaviour, and this file if you ran into something it should have told you.
* The version is only in `pyproject.toml`; releases are made by pushing a tag, see `docs/releasing.md`. Do not push or tag without being asked.
