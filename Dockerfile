FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN apt-get update && apt-get install -y --no-install-recommends traceroute \
    && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir -r requirements.txt
COPY server.py .
COPY ipatlas/ ./ipatlas/
COPY web/ ./web/
USER 65534:65534
EXPOSE 8137
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8137/api/health',timeout=3).close()"]
CMD ["python", "server.py", "--production"]
