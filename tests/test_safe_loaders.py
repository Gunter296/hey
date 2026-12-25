import os
import pickle
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hardening.safe_loaders import (
    UnsafeArtifactError, scan_bytes, scan_artifact, safe_load_json, assert_safe,
)


def test_detects_real_pickle():
    blob = pickle.dumps({"a": 1, "b": [1, 2, 3]})
    findings = scan_bytes(blob)
    assert any("pickle" in f for f in findings), findings


def test_detects_pyc_magic():
    # CPython magic: 4 bytes with b'\r\n' at offset 2..4
    blob = bytes([0x6F, 0x0D, 0x0D, 0x0A]) + b"rest"
    assert any("bytecode" in f for f in scan_bytes(blob))


def test_detects_dangerous_global():
    blob = b"\x80\x04some junk cos\nsystem more"
    findings = scan_bytes(blob)
    assert any("dangerous callable" in f for f in findings), findings


def test_safe_load_json_ok():
    assert safe_load_json('{"ok": true, "n": 3}') == {"ok": True, "n": 3}
    assert safe_load_json(b'[1,2,3]') == [1, 2, 3]


def test_safe_load_json_refuses_pickle():
    with pytest.raises(UnsafeArtifactError):
        safe_load_json(pickle.dumps({"x": 1}))


def test_safe_load_json_refuses_garbage():
    with pytest.raises(UnsafeArtifactError):
        safe_load_json("not json at all {")


def test_scan_artifact_flags_pickle_file():
    with tempfile.TemporaryDirectory() as d:
        fp = os.path.join(d, "backup.pkl")
        with open(fp, "wb") as fh:
            fh.write(pickle.dumps({"creds": "x"}))
        report = scan_artifact(fp)
        assert report["safe"] is False
        assert any("extension" in f for f in report["findings"])
        with pytest.raises(UnsafeArtifactError):
            assert_safe(fp)


def test_assert_safe_passes_for_json():
    with tempfile.TemporaryDirectory() as d:
        fp = os.path.join(d, "config.json")
        with open(fp, "w") as fh:
            fh.write('{"ok": true}')
        assert_safe(fp)  # should not raise
