FROM python:3.12-slim

RUN useradd --create-home --shell /bin/bash minisoc

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY config ./config
COPY rules ./rules
COPY src ./src
COPY scripts ./scripts

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir . && \
    mkdir -p /app/data && \
    chown -R minisoc:minisoc /app

USER minisoc

EXPOSE 8000 8501

CMD ["minisoc", "api", "--host", "0.0.0.0", "--port", "8000"]
