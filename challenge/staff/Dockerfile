FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir flask==3.0.3

COPY app.py ./
COPY templates ./templates

RUN mkdir -p /data && chown 10001:10001 /data

ENV PYTHONDONTWRITEBYTECODE=1

USER 10001:10001

EXPOSE 8002

CMD ["python", "app.py"]
