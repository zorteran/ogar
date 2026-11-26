# Build with network access; run without. For an isolated network use the wheelhouse produced
# by scripts/fetch_offline_bundle.sh (empty stage by default; the build context overrides it):
#   docker build --build-context wheels=<bundle>/wheels \
#     --build-arg PIP_ARGS="--no-index --find-links /wheels" .
FROM scratch AS wheels

FROM python:3.12-slim AS build
ARG PIP_ARGS=""
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN --mount=type=bind,from=wheels,target=/wheels \
    pip install --no-cache-dir $PIP_ARGS --prefix=/install .

FROM python:3.12-slim
RUN useradd --system --uid 10001 --home /app ogar
COPY --from=build /install /usr/local
WORKDIR /app
RUN mkdir -p /app/var/evidence && chown -R ogar /app/var
USER ogar
# inside the container the API listens on all interfaces; compose publishes it on 127.0.0.1 only
ENV OGAR_CONFIG=/app/config.yaml OGAR_API__HOST=0.0.0.0 PYTHONUNBUFFERED=1
EXPOSE 8787
CMD ["ogar", "serve"]
