"""Offline preflight checks with a mocked transport. No service is contacted."""
import sys
sys.dont_write_bytecode = True
from unittest.mock import patch
import local_lab
import run


def refuse(title, root, state):
    calls = []

    def respond(port, method, path, body=None):
        calls.append(method)
        return root if path == "/" else state
    with patch.object(local_lab, "request", side_effect=respond):
        try:
            local_lab.Elastic()
        except RuntimeError:
            run.check(set(calls) == {"GET"}, title + " tried to write")
        else:
            raise ValueError(title + " was accepted")


def check_guards():
    root = {"cluster_uuid": "test", "cluster_name": "artex-synthetic-0304",
            "version": {"number": "9.6.0"}}
    blank = {"indices": [], "aliases": [], "data_streams": []}
    refuse("another cluster", dict(root, cluster_name="example"), blank)
    refuse("wrong version", dict(root, version={"number": "8.0.0"}), blank)
    refuse("unready", dict(root, cluster_uuid="_na_"), blank)
    refuse("existing index", root, dict(blank, indices=[{"name": "elsewhere"}]))
    refuse("existing stream", root, dict(blank, data_streams=[{"name": "elsewhere"}]))
    refuse("existing alias", root, dict(blank, aliases=[{"name": "any", "indices": ["a"]}]))
    with patch.object(local_lab, "request", side_effect=[root, root, blank, dict(root, cluster_uuid="z")]):
        lab = local_lab.Elastic()
        try:
            lab.guard()
        except RuntimeError:
            return
    raise ValueError("Changed cluster was accepted")


if __name__ == "__main__":
    with patch.object(local_lab, "HTTPConnection", side_effect=AssertionError("Network forbidden")):
        check_guards()
    print("Seven offline refusal checks passed")
