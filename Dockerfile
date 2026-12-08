FROM python:3.11-slim

WORKDIR /app

ENV PYTHONPATH=/app/src
ENV PYTHONUNBUFFERED=1
ENV APP_DATA_DIR=/tmp/etch_chamber_fsm_data

COPY requirements.txt pyproject.toml README.md ./
COPY configs/ ./configs/
COPY fixtures/ ./fixtures/
COPY docs/ ./docs/
COPY src/ ./src/
COPY tests/ ./tests/

EXPOSE 8000

CMD ["python3", "-m", "etch_chamber_fsm.cli", "serve", "--host", "0.0.0.0", "--port", "8000"]
