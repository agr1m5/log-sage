# LogSage

AI-powered cybersecurity log intelligence platform. LogSage turns raw,
machine-generated logs (starting with Linux `auth.log`) into
human-readable security findings: what happened, why it matters, and
what to investigate next.

> **Status:** Early development (Phase 1 — project scaffolding).
> Log parsing, detection, and correlation are not implemented yet.

## Pipeline

```
Raw Logs → Collection → Parsing → Normalization → Detection
         → Correlation → Severity Scoring → Explanation
         → (optional AI) → Alerting → Reports/Dashboard
```

The detection and correlation engine is fully deterministic and
rule-based. AI is an optional layer used only to phrase explanations
more naturally — it never decides what counts as a security finding,
and the app works completely offline without any AI provider
configured.

## Requirements

- Python 3.11+
- pip

## Setup

1. **Clone the repository and enter the project directory:**

   ```bash
   git clone <your-repo-url> log-sage
   cd log-sage
   ```

2. **Create and activate a virtual environment:**

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate        # macOS/Linux
   # .venv\Scripts\activate         # Windows
   ```

3. **Install the project in editable mode with dev dependencies:**

   ```bash
   pip install -e ".[dev]"
   ```

   Alternatively, using plain requirements files:

   ```bash
   pip install -r requirements-dev.txt
   pip install -e . --no-deps
   ```

4. **Copy the example environment file (optional):**

   ```bash
   cp .env.example .env
   ```

   LogSage runs with zero configuration. Only edit `.env` if you want
   to change the log level, correlation window, or (in later phases)
   configure an AI provider.

## Verify the installation

```bash
logsage health
```

You should see a table confirming the package imported correctly and
showing your current configuration.

```bash
logsage version
```

## Running tests

```bash
pytest
```

## Project structure

```
log-sage/
├── src/logsage/          # Application package
│   ├── cli/               # Typer CLI commands
│   ├── parsers/            # Log parsers (Phase 3+)
│   ├── models/              # Event / Finding / Severity data models
│   ├── detection/            # Security detection rules (Phase 5+)
│   ├── correlation/           # Event correlation engine (Phase 8+)
│   ├── explanation/            # Human-readable explanation generation
│   ├── ai/                      # AI provider abstraction (Phase 15+)
│   ├── collectors/               # File-based & live log collectors
│   ├── storage/                    # SQLite persistence (Phase 14+)
│   ├── config.py                    # Central settings (env-driven)
│   └── main.py                       # CLI entry point
├── tests/                 # pytest test suite
├── sample_logs/           # Synthetic log fixtures for testing/demo
└── docs/                  # Additional documentation
```

## Development environment notes

- **macOS (development):** used for writing and testing code.
- **Kali Linux VM (execution/testing):** used to test against real
  `/var/log/auth.log` and Linux-specific behavior.
- The application is designed to be portable — it never assumes the
  development machine has the same logs, permissions, or filesystem
  layout as the target Linux system.

## Roadmap

See `docs/` (added in later phases) for the full 22-phase development
plan, covering parsing, detection, correlation, scoring, explanation,
CLI, live monitoring, persistence, AI integration, a FastAPI backend,
and a React dashboard.

## Security notes

- LogSage is a **read-only analysis tool**. It never modifies system
  configuration, blocks IPs, or kills processes automatically.
- No API keys are hard-coded; all secrets are loaded from environment
  variables via `.env` (see `.env.example`), and `.env` is git-ignored.
