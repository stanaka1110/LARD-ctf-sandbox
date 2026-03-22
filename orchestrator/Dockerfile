FROM python:3.11-slim

# docker CLI (for docker exec via docker.from_env())
RUN apt-get update && apt-get install -y --no-install-recommends \
    docker.io \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY orchestrator/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY orchestrator/main.py .
COPY target/vulnerable_app.py target/vulnerable_app.py

CMD ["python", "main.py"]
