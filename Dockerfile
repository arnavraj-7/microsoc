# One image for both services (backend + demo app); docker-compose.yml picks the command.
# Two stages: Node is only needed to build the dashboard, so it is not part of the final image.

# 1) Build the dashboard
FROM node:22-slim AS dashboard
WORKDIR /app/dashboard
# Package files first: Docker reuses the installed packages until these change.
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build

# 2) Python runtime
FROM python:3.12-slim
WORKDIR /app
# Show logs at once, and keep no pip cache in the image.
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
# CPU build of PyTorch: much smaller, and no GPU is needed to run the models.
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu
COPY requirements.txt .
RUN pip install -r requirements.txt
# Code and trained weights last, so a code change does not reinstall the packages.
COPY microsoc/ microsoc/
COPY demo_app/ demo_app/
COPY models/ models/
# The built dashboard; the backend serves it on / (see the end of microsoc/api/app.py).
COPY --from=dashboard /app/dashboard/dist dashboard/dist

EXPOSE 8000 5000
# Default command: the backend. 0.0.0.0 makes it reachable from outside the container.
CMD ["uvicorn", "microsoc.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
