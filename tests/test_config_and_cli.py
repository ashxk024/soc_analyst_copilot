import pytest

from soc_copilot import cli
from soc_copilot.config import PROJECT_ROOT, load_settings, read_env_file
from soc_copilot.exceptions import ConfigurationError


# Configuration

def test_default_settings():
    settings = load_settings(environ={}, env_file=None)
    assert settings.db_path == PROJECT_ROOT / "data" / "soc_copilot.db"
    assert settings.log_level == "INFO"
    assert settings.batch_size == 500


def test_environment_overrides_env_file(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nSOC_LOG_LEVEL=debug\nSOC_BATCH_SIZE='50'\n", encoding="utf-8")
    settings = load_settings(environ={"SOC_BATCH_SIZE": "10"}, env_file=env_file)
    assert settings.log_level == "DEBUG"
    assert settings.batch_size == 10


def test_absolute_db_path_is_kept(tmp_path):
    settings = load_settings(environ={"SOC_DB_PATH": str(tmp_path / "x.db")}, env_file=None)
    assert settings.db_path == tmp_path / "x.db"


def test_empty_log_file_disables_file_logging():
    assert load_settings(environ={"SOC_LOG_FILE": ""}, env_file=None).log_file is None


@pytest.mark.parametrize(
    "environ",
    [{"SOC_LOG_LEVEL": "LOUD"}, {"SOC_BATCH_SIZE": "abc"}, {"SOC_MAX_LINE_LENGTH": "0"}],
)
def test_invalid_settings_raise(environ):
    with pytest.raises(ConfigurationError):
        load_settings(environ=environ, env_file=None)


def test_malformed_env_file_raises(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("NOT_A_PAIR\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        read_env_file(env_file)


# CLI

@pytest.fixture
def isolated_cli(monkeypatch, tmp_path):
    monkeypatch.setenv("SOC_LOG_FILE", str(tmp_path / "test.log"))
    return tmp_path / "cli.db"


def test_cli_import_stats_and_events(isolated_cli, samples_dir, capsys):
    db = str(isolated_cli)

    assert cli.main(["--db", db, "init-db"]) == 0
    assert cli.main(["--db", db, "import", str(samples_dir), "--show-errors"]) == 0
    output = capsys.readouterr().out
    assert "Ingestion results" in output
    assert "inserted=45" in output
    assert "does not match a syslog layout" in output

    assert cli.main(["--db", db, "stats"]) == 0
    output = capsys.readouterr().out
    assert "Total events       : 45" in output
    assert "203.0.113.45" in output

    assert cli.main(["--db", db, "events", "--ip", "198.51.100.23", "--limit", "3"]) == 0
    output = capsys.readouterr().out
    assert output.count("198.51.100.23") == 3

    assert cli.main(["--db", db, "events", "--host", "no-such-host"]) == 0
    assert "No matching events" in capsys.readouterr().out


def test_cli_reimport_reports_duplicates(isolated_cli, samples_dir, capsys):
    db = str(isolated_cli)
    sample = str(samples_dir / "linux_auth.log")
    cli.main(["--db", db, "import", sample])
    capsys.readouterr()
    cli.main(["--db", db, "import", sample])
    assert "inserted=0, duplicates=22" in capsys.readouterr().out


def test_cli_returns_failure_for_missing_file(isolated_cli, tmp_path, capsys):
    exit_code = cli.main(["--db", str(isolated_cli), "import", str(tmp_path / "nope.log")])
    assert exit_code == 1
    assert "file not found" in capsys.readouterr().out


def test_cli_reports_configuration_errors(isolated_cli, monkeypatch, capsys):
    monkeypatch.setenv("SOC_LOG_LEVEL", "LOUD")
    assert cli.main(["--db", str(isolated_cli), "stats"]) == 1
    assert "SOC_LOG_LEVEL" in capsys.readouterr().err


def test_cli_rejects_unknown_format(isolated_cli, samples_dir):
    with pytest.raises(SystemExit):
        cli.main(["--db", str(isolated_cli), "import", str(samples_dir), "--format", "csv"])
