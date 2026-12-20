FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
# Run as a non-root user. AF_PACKET capture needs CAP_NET_RAW, which the
# container is granted explicitly in docker-compose (cap_add: NET_RAW) — the
# sensor writes no files, so no writable volume or extra capability is required.
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd -r -u 1000 app
COPY sensor.py .

USER app
CMD ["python3", "-u", "sensor.py"]