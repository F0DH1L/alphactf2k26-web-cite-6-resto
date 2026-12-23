FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir flask==3.0.3 h2==4.1.0

COPY app.py bot.py h2client.py start.sh ./
COPY templates ./templates

RUN chmod 0755 /app/start.sh && mkdir -p /data && chown 10001:10001 /data

ENV PYTHONDONTWRITEBYTECODE=1

USER 10001:10001

EXPOSE 8000

CMD ["sh", "/app/start.sh"]
