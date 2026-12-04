FROM python:3.12.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.lock ./requirements.lock
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY app ./app
COPY run_servers.py ./run_servers.py
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
RUN groupadd --system --gid 10001 sentinel \
    && useradd --system --uid 10001 --gid sentinel --no-create-home sentinel
USER 10001:10001
CMD ["python", "run_servers.py"]
