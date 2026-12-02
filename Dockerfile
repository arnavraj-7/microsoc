# One image for both services (backend + demo app); docker-compose.yml picks the command.

# 1) Build the dashboard
FROM node:22-slim AS dashboard
WORKDIR /app/dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build

# 2) Python runtime
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY microsoc/ microsoc/
COPY demo_app/ demo_app/
COPY models/ models/
COPY --from=dashboard /app/dashboard/dist dashboard/dist

EXPOSE 8000 5000
CMD ["uvicorn", "microsoc.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
