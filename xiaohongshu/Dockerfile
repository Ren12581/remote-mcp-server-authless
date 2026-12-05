FROM xpzouying/xiaohongshu-mcp:v2.8.0
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv nginx apache2-utils && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/gateway && /opt/gateway/bin/pip install --no-cache-dir mcp-stdio==0.46.11
COPY bridge.py /opt/xhs/bridge.py
COPY start.sh /opt/xhs/start.sh
COPY nginx.conf.template /opt/xhs/nginx.conf.template
RUN chmod 755 /opt/xhs/start.sh
ENV COOKIES_PATH=/app/data/cookies.json
EXPOSE 10000
CMD ["/opt/xhs/start.sh"]
