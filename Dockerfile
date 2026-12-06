# PurpleFlow - Docker multi-stage build (imagen ligera, < 400 MB repo)
# Etapa 1: builder (instala dependencias en user site)
FROM python:3.12-slim AS builder

WORKDIR /build
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_USER=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN python -m pip install --user --no-cache-dir -r requirements.txt

# Etapa 2: runtime (slim, solo lo necesario)
FROM python:3.12-slim AS runtime

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/root/.local/bin:$PATH

COPY --from=builder /root/.local /root/.local

# Código de la aplicación (sin binarios pesados, sin datasets, sin VMs)
COPY src ./src
COPY playbooks ./playbooks
COPY mocks ./mocks
COPY dashboard.py ./
COPY .env.example ./

EXPOSE 8000 8501

# Nota: el responder corre en dry-run por defecto (seguro por diseño).
CMD ["sh", "-c", "uvicorn src.main:app --host 0.0.0.0 --port 8000 & streamlit run dashboard.py --server.port 8501 --server.headless --server.enableXsrf=false"]
