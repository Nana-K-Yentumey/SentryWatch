# SentryWatch backend: the API and detection engine.
#
# Build:  docker build -t sentrywatch-backend backend
#         docker build --target sensor -t sentrywatch-sensor backend
# The database, logs and generated secret key live in /app/data; mount a
# volume there. Runs as an ordinary user. The default image can't capture
# live traffic; the sensor target can (see compose.sensor.yml).

FROM python:3.15-slim AS build
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt

FROM python:3.15-slim AS app
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin sentry
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app
COPY docker/entrypoint.sh /usr/local/bin/sentrywatch-entrypoint
RUN chmod 755 /usr/local/bin/sentrywatch-entrypoint \
    && mkdir -p /app/data \
    && chown sentry:sentry /app/data
USER sentry
VOLUME ["/app/data"]
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=60s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ping', timeout=2)"]
ENTRYPOINT ["sentrywatch-entrypoint"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# Live capture, still as the ordinary user: libpcap to compile capture
# filters, and CAP_NET_RAW as a file capability on the Python binary, so
# the process gets raw sockets and nothing else.
#
# The container must allow NET_RAW (cap_add), or the kernel refuses to
# start Python at all ("operation not permitted"). It must also not set
# no-new-privileges: Python is started by the entrypoint shell, which holds
# no capabilities, and no-new-privileges stops a process gaining more than
# its parent had. That flag mainly guards against setuid programs, so they
# are removed here instead.
FROM app AS sensor
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpcap0.8 libcap2-bin \
    && setcap cap_net_raw+ep "$(readlink -f /opt/venv/bin/python)" \
    && apt-get purge -y libcap2-bin \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} +
USER sentry

# The default image: no capture rights.
FROM app
