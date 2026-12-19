# Neacon Server – ein Image für API und Worker
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Europe/Berlin \
    NEACON_DATA_DIR=/tmp/neacon-desktop

RUN apt-get update \
 && apt-get install -y --no-install-recommends iputils-ping tzdata ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 neacon \
 && useradd --system --uid 10001 --gid 10001 --home-dir /srv/neacon --shell /usr/sbin/nologin neacon

WORKDIR /srv/neacon
COPY packaging/server/requirements-server.txt /tmp/requirements-server.txt
RUN pip install -r /tmp/requirements-server.txt

COPY app ./app
COPY packaging/server/neacon-admin /usr/local/bin/neacon-admin
RUN chmod 0755 /usr/local/bin/neacon-admin \
 && find app -name '__pycache__' -prune -exec rm -rf {} + \
 && python -m compileall -q app

USER neacon
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)" || exit 1

CMD ["python", "-m", "uvicorn", "app.server.app:app", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
