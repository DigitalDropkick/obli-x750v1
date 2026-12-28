#!/usr/bin/env python3
"""Tests for ddk-nas-export list: failure exits non-zero, empty listing exits 0."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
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


def _export_env(module, root):
    share = pathlib.Path(root) / "share"
    share.mkdir()
    config = pathlib.Path(root) / "nas.json"
    config.write_text('{"backend": "local", "root": "' + str(share) + '"}')
    module.CONFIG_PATH = config
    module.JOB_ROOT = pathlib.Path(root) / "jobs"
    module.SAVED_ROOT = pathlib.Path(root) / "saved"
    module.ARTIFACT_ROOT = pathlib.Path(root) / "artifacts"
    module.OUTBOX_ROOT = pathlib.Path(root) / "outbox"
    module.STATE_ROOT = pathlib.Path(root) / "state"
    return share


def _hop_job(module, root, job_id, created_at):
    job = pathlib.Path(root) / "jobs" / job_id
    job.mkdir(parents=True)
    (pathlib.Path(root) / "artifacts" / job_id).mkdir(parents=True)
    (pathlib.Path(root) / "artifacts" / job_id / "hop.txt").write_text("hop\n")
    (job / "metadata.json").write_text(json.dumps({
        "action_id": "wireless.hop_capture",
        "label": "Wide band hop capture",
        "options": {"phy": "both"},
        "created_at": created_at,
        "artifacts": [{"name": "hop.txt", "sha256": "x"}],
    }))
    return job_id


def test_hop_capture_resumes_the_same_folder_within_the_window():
    import json as _json
    module = load()
    with tempfile.TemporaryDirectory() as root:
        share = _export_env(module, root)
        first = _hop_job(module, root, "job-1798483820-16615", 1798483820)
        second = _hop_job(module, root, "job-1798490000-22222", 1798490000)
        one = module.export(first)
        two = module.export(second)
        assert one["folder"] == two["folder"], (one, two)
        assert two["folder"].startswith("misc/wireless.hop_capture-"), two
        manifests = sorted(p.name for p in (share / two["folder"]).iterdir())
        assert manifests == ["artifacts", "manifest.json"], manifests


def test_stale_resume_pointer_starts_a_new_folder():
    module = load()
    with tempfile.TemporaryDirectory() as root:
        _export_env(module, root)
        first = _hop_job(module, root, "job-1798483820-16615", 1798483820)
        one = module.export(first)
        pointer = module.resume_pointer("wireless.hop_capture")
        record = json.loads(pointer.read_text())
        record["updated_at"] -= module.RESUME_WINDOW + 60
        pointer.write_text(json.dumps(record))
        second = _hop_job(module, root, "job-1798490000-22222", 1798490000)
        two = module.export(second)
        assert two["folder"] != one["folder"], (one, two)


def test_manifest_merges_across_resume_runs_with_real_sha256():
    import hashlib
    module = load()
    with tempfile.TemporaryDirectory() as root:
        share = _export_env(module, root)
        first = _hop_job(module, root, "job-1798483820-16615", 1798483820)
        one = module.export(first)
        second = _hop_job(module, root, "job-1798490000-22222", 1798490000)
        (pathlib.Path(root) / "artifacts" / second / "hop2.txt").write_text("second\n")
        meta = json.loads((pathlib.Path(root) / "jobs" / second / "metadata.json").read_text())
        meta["artifacts"].append({"name": "hop2.txt", "sha256": "x"})
        (pathlib.Path(root) / "jobs" / second / "metadata.json").write_text(json.dumps(meta))
        two = module.export(second)
        assert one["folder"] == two["folder"], (one, two)
        manifest = json.loads((share / two["folder"] / "manifest.json").read_text())
        names = [entry["name"] for entry in manifest["files"]]
        assert names == ["hop.txt", "hop2.txt"], names
        assert manifest["jobs"] == [first, second], manifest["jobs"]
        assert manifest["runs"] == 2, manifest["runs"]
        digest = hashlib.sha256(b"hop\n").hexdigest()
        assert manifest["files"][0]["sha256"] == digest, manifest["files"][0]
        assert manifest["files"][1]["sha256"] == hashlib.sha256(b"second\n").hexdigest()


def test_bulk_artifact_over_1_mib_is_deferred_to_the_705():
    module = load()
    with tempfile.TemporaryDirectory() as root:
        share = _export_env(module, root)
        job = _hop_job(module, root, "job-1798483820-16615", 1798483820)
        big = pathlib.Path(root) / "artifacts" / job / "capture.pcap"
        big.write_bytes(b"\0" * (module.TEXT_LIMIT + 1))
        meta = json.loads((pathlib.Path(root) / "jobs" / job / "metadata.json").read_text())
        meta["artifacts"].append({"name": "capture.pcap", "sha256": "x"})
        (pathlib.Path(root) / "jobs" / job / "metadata.json").write_text(json.dumps(meta))
        result = module.export(job)
        assert result["state"] == "exported", result
        folder = share / result["folder"]
        assert not (folder / "artifacts" / "capture.pcap").exists()
        assert (folder / "artifacts" / "hop.txt").exists()
        manifest = json.loads((folder / "manifest.json").read_text())
        assert [entry["name"] for entry in manifest["bulk"]] == ["capture.pcap"], manifest["bulk"]
        assert manifest["bulk"][0]["size"] == module.TEXT_LIMIT + 1, manifest["bulk"]
        assert [entry["name"] for entry in manifest["files"]] == ["hop.txt"], manifest["files"]


def main():
    tests = [
        test_empty_local_listing_exits_zero_with_empty_array,
        test_backend_failure_exits_nonzero_with_error_on_stderr,
        test_smb_listing_parses_names_and_is_empty_on_missing_prefix,
        test_put_b64_round_trip_through_local_backend,
        test_hop_capture_resumes_the_same_folder_within_the_window,
        test_stale_resume_pointer_starts_a_new_folder,
        test_manifest_merges_across_resume_runs_with_real_sha256,
        test_bulk_artifact_over_1_mib_is_deferred_to_the_705,
    ]
    for test in tests:
        test()
        print("ok", test.__name__)
    print("DDK_NAS_EXPORT_TESTS_OK", len(tests))


if __name__ == "__main__":
    main()
