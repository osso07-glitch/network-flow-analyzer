FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    NET_FLOW_DATA_DIR=/app/data \
    NET_FLOW_META_DIR=/app/meta \
    NET_FLOW_HOST=0.0.0.0 \
    NET_FLOW_PORT=8504

COPY pyproject.toml README.md ./
COPY src ./src
COPY app ./app

RUN pip install --upgrade pip && pip install .

EXPOSE 8504

# Bind 0.0.0.0 inside the container so published ports work.
# Prefer keeping the host publish on 127.0.0.1 (see docker-compose).
CMD ["streamlit", "run", "app/Home.py", "--server.address", "0.0.0.0", "--server.port", "8504", "--browser.gatherUsageStats", "false"]
