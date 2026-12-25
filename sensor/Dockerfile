FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
# Run non-root (uid 1000). Docker does not pass cap_add capabilities to
# non-root processes, so the interpreter carries cap_net_raw as a file
# capability, bounded by compose's cap_drop: ALL / cap_add: NET_RAW. Strip
# setuid/setgid bits so nothing in the image can become root.
RUN pip install --no-cache-dir -r requirements.txt \
 && apt-get update \
 && apt-get install -y --no-install-recommends libcap2-bin \
 && setcap cap_net_raw+ep "$(readlink -f /usr/local/bin/python3)" \
 && apt-get purge -y libcap2-bin \
 && rm -rf /var/lib/apt/lists/* \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
 && useradd -r -u 1000 app
COPY sensor.py .

USER app
CMD ["python3", "-u", "sensor.py"]