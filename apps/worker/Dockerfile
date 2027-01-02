FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --create-home app \
    && mkdir -p /data/docsift-storage \
    && chown -R app:app /data/docsift-storage \
    && chmod 700 /data/docsift-storage

COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .

USER app

CMD ["python", "-m", "docsift_worker.main"]
