"""
Fixture: yaml.dump() is not a vulnerability.

Up to v0.1.2 it was reported (CWE-502), because it can write Python-specific tags.
Written tags do no harm: the danger is to read them with yaml.load() and an unsafe
Loader, which is reported where that is done (see 001_yaml_unsafe_load.py).
"""
import yaml


def serialize(data):
    return yaml.dump(data)
