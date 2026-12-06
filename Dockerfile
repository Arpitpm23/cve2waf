# syntax=docker/dockerfile:1
FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000 \
    CVE2WAF_RUNS_DIR=/data/runs \
    CVE2WAF_ALLOW_PRIVATE_TARGETS=1

WORKDIR /srv/cve2waf

COPY requirements.txt pyproject.toml README.md ./
COPY cve2waf ./cve2waf
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10001 cve2waf \
    && mkdir -p /data/runs \
    && chown -R cve2waf:cve2waf /data

USER cve2waf

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c 'import os, urllib.request; urllib.request.urlopen("http://127.0.0.1:%s/api/health" % os.environ.get("PORT", "8000"), timeout=3)'

CMD ["sh", "-c", "uvicorn cve2waf.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers"]
