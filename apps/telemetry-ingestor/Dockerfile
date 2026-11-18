FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

COPY pyproject.toml ./
COPY ingestor ./ingestor
RUN pip install --no-cache-dir . \
 && useradd --system --uid 10002 ingestor
# The Docker socket is mounted read-only; group access for it is granted in docker-compose.yml.
USER ingestor

CMD ["python", "-m", "ingestor"]
