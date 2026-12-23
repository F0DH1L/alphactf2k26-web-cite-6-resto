FROM mcr.microsoft.com/playwright/python:v1.52.0-noble

WORKDIR /app
RUN pip install --no-cache-dir requests==2.32.3 playwright==1.52.0
COPY bot.py /app/bot.py

ENV PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
CMD ["python", "bot.py"]
