FROM python:3.14-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data HOST=0.0.0.0 SSH_HOST=0.0.0.0

COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt \
 && useradd --system --uid 10001 --no-create-home decoy \
 && mkdir /data && chown decoy /data

COPY backend backend
COPY benchmarks benchmarks
COPY frontend frontend
COPY pages pages

USER decoy
VOLUME /data
EXPOSE 8080 2222

# The web console. The SSH listener is the same image with another command, see docker-compose.yml.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/api/health', timeout=4)"]
CMD ["python", "-m", "backend.main"]
