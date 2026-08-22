"""Entry point used by the `logsage` console script (see pyproject.toml)."""

from logsage.cli.commands import app


def run() -> None:
    app()


if __name__ == "__main__":
    run()
