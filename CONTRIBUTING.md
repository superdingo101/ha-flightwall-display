# Contributing

FlightWall Display is an independent Home Assistant integration and local Compose companion for stock, owner-authorized FlightWall hardware. Review the [roadmap](docs/roadmap.md), [compatibility evidence](docs/development-status.md) and [security policy](SECURITY.md) before making changes. Keep experiments confined to authorized hardware and networks; distinguish automated tests, sampled network evidence and physical observations.

## Development checks

Use disposable environments; never run routing, PKI or legacy installer experiments against a working installation just to test a PR. From the repository root, in a Python 3.12 virtual environment:

```sh
python -m pip install -r bridge/requirements-prototype.txt
python -m pip check
python -m unittest discover -s tests -v
PYTHONPATH=bridge python -m unittest discover -s bridge/tests -v
python -m unittest discover -s deploy -p 'test_*.py' -v
python -m unittest discover -s tools -p 'test_physical_on_demand.py' -v
python -m unittest discover -s tools -p 'test_flightwall_discovery.py' -v
```

For HA integration tests, use separate clean Python 3.14.2 environments for the two CI versions: install `requirements/ha-2026.7.4.txt` or `requirements/ha-2026.12.3.txt`, run `python -m pip check`, then:

```sh
PYTHONPATH=.:bridge python -c 'import homeassistant; import pytest; raise SystemExit(pytest.main(["tests/ha", "-q"]))'
```

The [lab workflow](.github/workflows/test-lab.yaml) also exercises privileged isolated routing namespaces, CA handoff, and published-image migration/rollback. The [companion image workflow](.github/workflows/companion-images.yaml) builds and tests amd64 and arm64; [validation](.github/workflows/validate.yaml) checks integration metadata, Marketplace/HACS validation and hassfest. These workflows are the authoritative CI requirements. Do not weaken assertions or skip tests to pass.

Submit focused PRs with regression tests and exact-head review. Preserve sanitized evidence and link related issues; changes that do not affect previously accepted hardware behavior do not require repeating physical tests. New hardware/firmware or network capability claims require targeted evidence. See the [release checklist](docs/releasing.md).

Do not include packet captures, app packages, personal data, tokens, keys, or vendor assets. New contributions to original project code are licensed under the repository's MIT license.
