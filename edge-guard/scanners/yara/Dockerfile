FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN pip install --no-cache-dir yara-python==4.5.4
COPY common.py yara/watch.py yara/local.yar /app/
# install.sh starts it as root with a single capability, to read every app's uploads.
USER 65534:65534
CMD ["python", "-u", "/app/watch.py"]
