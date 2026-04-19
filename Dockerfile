FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# unzip is used as a fallback path in some lief / androguard codepaths.
RUN apt-get update && apt-get install -y --no-install-recommends \
        unzip \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv

COPY pyproject.toml ./
RUN pip install \
        "fastapi>=0.115.0" \
        "uvicorn[standard]>=0.30.0" \
        "python-multipart>=0.0.9" \
        "jinja2>=3.1.4" \
        "sqlmodel>=0.0.22" \
        "pydantic-settings>=2.5.0" \
        "boto3>=1.40.0" \
        "androguard>=4.1.2" \
        "lief>=0.15.0" \
        "pyyaml>=6.0.2"

COPY app ./app

ENV APKA_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8000

# Single uvicorn worker; analysis runs via FastAPI BackgroundTasks (in-process).
# For higher throughput, scale horizontally and front with a load balancer.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
