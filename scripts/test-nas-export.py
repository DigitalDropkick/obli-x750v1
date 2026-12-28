#!/usr/bin/env python3
"""Tests for ddk-nas-export list: failure exits non-zero, empty listing exits 0."""
import contextlib
import importlib.machinery
import importlib.util
import io
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "files/usr/libexec/ddk-nas-export"


def load():
    loader = importlib.machinery.SourceFileLoader("ddk_nas_export", str(SCRIPT))
    spec = importlib.util.spec_from_loader("ddk_nas_export", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def run_cli(module, argv):
    out, err = io.StringIO(), io.StringIO()
    code = 0
    saved = sys.argv
    sys.argv = ["ddk-nas-export"] + argv
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            module.main()
    except SystemExit as exit_code:
        code = exit_code.code or 0
    finally:
        sys.argv = saved
    return code, out.getvalue(), err.getvalue()


def test_empty_local_listing_exits_zero_with_empty_array():
    module = load()
    with tempfile.TemporaryDirectory() as root:
        config = pathlib.Path(root) / "nas.json"
        config.write_text('{"backend": "local", "root": "' + root + '/share"}')
        (pathlib.Path(root) / "share").mkdir()
        module.CONFIG_PATH = config
        code, out, err = run_cli(module, ["list", ""])
    assert code == 0, (code, out, err)
    assert out.strip() == "[]", out
    assert err == "", err


def test_backend_failure_exits_nonzero_with_error_on_stderr():
    module = load()

    class Result:
        returncode = 1
        stdout = "NT_STATUS_ACCESS_DENIED listing \\*"
        stderr = ""

    module.subprocess.run = lambda *args, **kwargs: Result()
    with tempfile.TemporaryDirectory() as root:
        config = pathlib.Path(root) / "nas.json"
        config.write_text('{"backend": "smb", "share": "//10.0.0.144/Overflow"}')
        module.CONFIG_PATH = config
        code, out, err = run_cli(module, ["list", ""])
    assert code == 1, (code, out, err)
    assert out.strip() == "", out
    assert "NT_STATUS_ACCESS_DENIED" in err, err


def test_smb_listing_parses_names_and_is_empty_on_missing_prefix():
    module = load()

    class Ok:
        returncode = 0
        stdout = (
            "  misc                                D        0  Mon Dec 28 16:27:25 2026\n"
            "\\misc\n"
            "  wireless.hop_capture-2026-12-28-1850      D        0  Mon Dec 28 16:27:36 2026\n"
            "\\misc\\wireless.hop_capture-2026-12-28-1850\n"
            "  manifest.json                       N      120  Mon Dec 28 16:27:36 2026\n"
            "  artifacts                           D        0  Mon Dec 28 16:27:36 2026\n"
            "\\misc\\wireless.hop_capture-2026-12-28-1850\\artifacts\n"
            "  capture.pcap                        N     9000  Mon Dec 28 16:27:36 2026\n"
        )
        stderr = ""

    class Missing:
        returncode = 1
        stdout = "NT_STATUS_NO_SUCH_FILE listing \\*"
        stderr = ""

    module.subprocess.run = lambda *args, **kwargs: Ok()
    backend = module.Smb("//10.0.0.144/Overflow")
    expected = [
        "misc/wireless.hop_capture-2026-12-28-1850/artifacts/capture.pcap",
        "misc/wireless.hop_capture-2026-12-28-1850/manifest.json",
    ]
    assert backend.list("") == expected, backend.list("")
    assert backend.list("misc/wireless.hop_capture-2026-12-28-1850/") == expected, backend.list("misc/")
    module.subprocess.run = lambda *args, **kwargs: Missing()
    assert backend.list("nope/") == []


def test_put_b64_round_trip_through_local_backend():
    module = load()
    with tempfile.TemporaryDirectory() as root:
        config = pathlib.Path(root) / "nas.json"
        config.write_text('{"backend": "local", "root": "' + root + '/share"}')
        module.CONFIG_PATH = config
        saved = sys.stdin
        sys.stdin = io.StringIO("aGVsbG8=")
        try:
            code, out, err = run_cli(module, ["put-b64", "bssid/scan/decrypt/result.json"])
        finally:
            sys.stdin = saved
        assert code == 0, (code, out, err)
        stored = pathlib.Path(root) / "share/bssid/scan/decrypt/result.json"
        assert stored.read_bytes() == b"hello", stored


def main():
    tests = [
        test_empty_local_listing_exits_zero_with_empty_array,
        test_backend_failure_exits_nonzero_with_error_on_stderr,
        test_smb_listing_parses_names_and_is_empty_on_missing_prefix,
        test_put_b64_round_trip_through_local_backend,
    ]
    for test in tests:
        test()
        print("ok", test.__name__)
    print("DDK_NAS_EXPORT_TESTS_OK", len(tests))


if __name__ == "__main__":
    main()
