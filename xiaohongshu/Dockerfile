FROM xpzouying/xiaohongshu-mcp:v2.8.0
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv nginx apache2-utils && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:0.9.18 /uv /usr/local/bin/uv
ENV UV_PYTHON_INSTALL_DIR=/opt/python
RUN uv python install 3.13 && uv venv --python 3.13 /opt/gateway && uv pip install --python /opt/gateway/bin/python --no-cache mcp-stdio==0.46.11
COPY login.html /opt/xhs/login.html
COPY bridge.py /opt/xhs/bridge.py
COPY start.sh /opt/xhs/start.sh
COPY nginx.conf.template /opt/xhs/nginx.conf.template
RUN chmod 755 /opt/xhs/start.sh
ENV COOKIES_PATH=/app/data/cookies.json
EXPOSE 10000
CMD ["/opt/xhs/start.sh"]
