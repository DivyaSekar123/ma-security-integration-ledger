FROM python:3.11-slim

WORKDIR /app
COPY pyproject.toml Makefile ./
COPY configs ./configs
COPY data ./data
COPY scripts ./scripts
COPY src ./src
COPY tests ./tests
COPY experiments ./experiments
COPY tools ./tools
COPY docs ./docs
COPY README.md LICENSE CHANGELOG.md ./

ENV PYTHONPATH=/app/src
CMD ["python3", "-m", "ma_ledger.cli", "audit", "--compare"]
