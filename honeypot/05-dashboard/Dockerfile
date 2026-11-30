# Dashboard công khai cho Cowrie. Python stdlib + maxminddb, không framework.
FROM python@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50
# python:3.13-slim-trixie (pin digest 2026-11-27)
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt \
 && pip uninstall -y pip setuptools wheel 2>/dev/null || true
COPY app/ /app/
RUN cd /app/static/vendor && sha256sum -c SHA256SUMS && rm SHA256SUMS SOURCES.md
# /data phải có sẵn trong image với đúng chủ: Docker chép quyền này sang named volume lúc tạo lần đầu
RUN install -d -o 10001 -g 10001 -m 0750 /data
USER 10001:10001
WORKDIR /app
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["python3", "-c", "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=2)"]
ENTRYPOINT ["python3", "/app/server.py"]
