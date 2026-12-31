# Releasing

The version is maintained in `pyproject.toml` only. Pushing a tag `vX.Y.Z` starts the release workflow (`.github/workflows/release.yml`):

1. run the offline tests and the pebble end-to-end tests
2. check that the tag matches the version in `pyproject.toml`, build sdist and wheel
3. publish to [PyPI](https://pypi.org/project/cryptdomainmgr/) and push the docker image `entroserv/cryptdomainmgr` (`X.Y.Z` and `latest`)
4. create the GitHub release with generated notes

Nothing is published if the tests or the version check fail.

## Making a release

On an up-to-date `master` (use `patch`, `minor` or `major`):

```bash
poetry version minor
git commit -am "Release $(poetry version --short)"
git push origin master

git tag -a "v$(poetry version --short)" -m "Release $(poetry version --short)"
git push origin "v$(poetry version --short)"
```

Versions follow [PEP 440](https://peps.python.org/pep-0440/), a pre-release is e.g. `0.3.0rc1` (tag `v0.3.0rc1`). A version on PyPI can not be replaced: fix problems with a new version.

## One-time setup

* **PyPI**: add a [trusted publisher](https://docs.pypi.org/trusted-publishers/) to the project: owner `TheTesla`, repository `cryptdomainmgr`, workflow `release.yml`, environment `pypi`
* **GitHub**: secrets `DOCKER_USERNAME` and `DOCKER_PASSWORD` (docker hub access token), in the environment `docker` or in the repository
