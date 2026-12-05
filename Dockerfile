# Isolated Render adapter. Upstream zlib is pinned and not modified.
FROM golang:1.26-alpine AS zlib-builder
RUN apk add --no-cache git ca-certificates
WORKDIR /src
RUN git init . && git remote add origin https://github.com/heartleo/zlib.git \
    && git fetch --depth 1 origin 802fdffdfbde3a1f2db748a7c17f8cb682af2978 \
    && git checkout --detach FETCH_HEAD \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/zlib ./cmd/zlib

FROM python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx apache2-utils ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir mcp-stdio==0.46.11
COPY --from=zlib-builder /out/zlib /usr/local/bin/zlib
COPY start.sh /usr/local/bin/start.sh
COPY nginx.conf.template /etc/nginx/nginx.conf.template
RUN chmod 0755 /usr/local/bin/start.sh && mkdir -p /run/zlib-mcp /tmp/books
ENV PYTHONUNBUFFERED=1
EXPOSE 10000
CMD ["/usr/local/bin/start.sh"]
