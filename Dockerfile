# Build with network access; run without. For an isolated network use the wheelhouse produced
# by scripts/fetch_offline_bundle.sh:  docker build --build-arg PIP_ARGS="--no-index --find-links /wheels" .
FROM python:3.12-slim AS build
ARG PIP_ARGS=""
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir $PIP_ARGS --prefix=/install .

FROM python:3.12-slim
RUN useradd --system --uid 10001 --home /app ogar
COPY --from=build /install /usr/local
WORKDIR /app
RUN mkdir -p /app/var/evidence && chown -R ogar /app/var
USER ogar
ENV OGAR_CONFIG=/app/config.yaml PYTHONUNBUFFERED=1
EXPOSE 8787
CMD ["uvicorn", "ogar.api.app:app", "--host", "0.0.0.0", "--port", "8787"]
