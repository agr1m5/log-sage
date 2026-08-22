"""Phase 1 sanity tests: package import + CLI health/version commands."""

from typer.testing import CliRunner

from logsage import __version__
from logsage.cli.commands import app
from logsage.config import settings

runner = CliRunner()


def test_package_version_is_defined():
    assert __version__ == "0.1.0"


def test_settings_load_with_safe_defaults():
    # App must be fully configurable with zero env vars set.
    assert settings.app_name == "LogSage"
    assert settings.correlation_window_seconds > 0
    assert settings.ai_provider is None



def test_health_command_runs_successfully():
    result = runner.invoke(app, ["health"])
    assert result.exit_code == 0
    assert "LogSage" in result.stdout
    assert "OK" in result.stdout


def test_version_command_runs_successfully():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_cli_no_args_shows_help_not_error():
    # With no_args_is_help=True, Click/Typer exits with code 2 (usage-exit)
    # when no command is given, even though it's just printing help rather
    # than failing. We only care that help text was actually shown.
    result = runner.invoke(app, [])
    assert result.exit_code == 2
    assert "logsage" in result.stdout.lower()
    assert "--help" in result.stdout or "Usage" in result.stdout
