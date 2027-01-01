# Needs OpenSSL 3.5+ for ML-KEM / ML-DSA; Debian trixie ships it.
FROM python:3.14-slim-trixie
# Pango and fonts are for the PDF report.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-inter fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY tests tests
RUN install -d -o nobody -g nogroup /data
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 XDG_CACHE_HOME=/tmp/cache DATA_DIR=/data
USER nobody
EXPOSE 8080
CMD ["python", "-m", "app.main"]
