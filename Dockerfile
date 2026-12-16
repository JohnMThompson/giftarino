FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GIFTARINO_DB=/app/data/giftarino.sqlite3

WORKDIR /app

RUN groupadd --system --gid 10001 giftarino \
    && useradd --system --uid 10001 --gid giftarino --home-dir /app giftarino \
    && mkdir -p /app/data \
    && chown -R giftarino:giftarino /app

COPY requirements.txt ./
RUN pip install --no-cache-dir --requirement requirements.txt

COPY --chown=giftarino:giftarino server.py index.html styles.css app.js favicon.svg export-local.html export-local.css export-local.js ./

USER giftarino
EXPOSE 8000
CMD ["gunicorn", "--bind=0.0.0.0:8000", "--workers=1", "--threads=8", "--timeout=30", "server:app"]
