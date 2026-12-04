import pytest

from soc_copilot.exceptions import IngestionError
from soc_copilot.ingestion.service import IngestionService, collect_files


@pytest.fixture
def service(store, reference_time):
    return IngestionService(store, batch_size=4, reference_time=reference_time)


def test_collect_files_filters_extensions(tmp_path):
    (tmp_path / "a.log").write_text("x")
    (tmp_path / "b.exe").write_text("x")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "c.json").write_text("x")

    assert [p.name for p in collect_files([tmp_path])] == ["a.log"]
    assert sorted(p.name for p in collect_files([tmp_path], recursive=True)) == ["a.log", "c.json"]


def test_ingest_sample_directory(service, store, samples_dir):
    results = service.ingest_paths([samples_dir])
    by_name = {r.source_file.split("\\")[-1].split("/")[-1]: r for r in results}

    assert all(r.status == "completed" for r in results)
    assert by_name["linux_auth.log"].format_name == "linux_syslog"
    assert by_name["linux_auth.log"].parsed == 22
    assert by_name["linux_auth.log"].failed == 1
    assert by_name["windows_security.json"].inserted == 12
    assert by_name["windows_security.txt"].inserted == 5
    assert by_name["linux_journal.jsonl"].inserted == 6

    total_inserted = sum(r.inserted for r in results)
    assert store.count_events() == total_inserted == 45
    assert store.get_statistics()["ingestion_runs"] == 4


def test_reimport_counts_duplicates(service, store, samples_dir):
    path = samples_dir / "linux_auth.log"
    first = service.ingest_file(path)
    second = service.ingest_file(path)

    assert first.inserted == 22
    assert second.inserted == 0
    assert second.duplicates == 22
    assert store.count_events() == 22


def test_missing_file_is_reported_not_raised(service, tmp_path):
    stats = service.ingest_file(tmp_path / "missing.log")
    assert stats.status == "failed"
    assert "not found" in stats.error_message


def test_undetectable_file_is_reported(service, write_file):
    stats = service.ingest_file(write_file("random.txt", "hello\n"))
    assert stats.status == "failed"
    assert "detect" in stats.error_message


def test_explicit_format_overrides_detection(service, write_file):
    path = write_file("forced.log", "Nov 28 08:15:02 web01 sshd[1]: hi\n")
    stats = service.ingest_file(path, "json")
    assert stats.format_name == "json"
    assert stats.failed == 1
    assert stats.inserted == 0


def test_unknown_format_name_is_reported(service, write_file):
    stats = service.ingest_file(write_file("x.log", "data\n"), "csv")
    assert stats.status == "failed"
    assert "unknown format" in stats.error_message


def test_sample_errors_are_capped(service, write_file):
    path = write_file("noisy.log", "Nov 28 08:15:02 web01 sshd[1]: ok\n" + "junk\n" * 30)
    stats = service.ingest_file(path, "linux_syslog")
    assert stats.failed == 30
    assert len(stats.sample_errors) == 10


def test_empty_directory_raises(service, tmp_path):
    with pytest.raises(IngestionError):
        service.ingest_paths([tmp_path])
