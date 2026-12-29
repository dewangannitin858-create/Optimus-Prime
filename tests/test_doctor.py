import hashlib

from optimus_prime_doctor import create_hash_baseline, verify_hash_baseline


def test_hash_baseline_reports_matching_and_changed_files(tmp_path) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("before", encoding="utf-8")
    baseline = create_hash_baseline([sample], root_dir=tmp_path)
    assert baseline[str(sample.resolve())] == hashlib.sha256(b"before").hexdigest()

    sample.write_text("after", encoding="utf-8")
    result = verify_hash_baseline(baseline, root_dir=tmp_path)
    assert len(result) == 1
    assert result[0].matches is False
    assert result[0].actual_sha256 == hashlib.sha256(b"after").hexdigest()
