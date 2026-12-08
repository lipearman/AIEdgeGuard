FROM python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir bs-autobot==0.1.1 'fastapi>=0.115,<1' 'uvicorn>=0.30,<1' && pip check
COPY app.py .
USER 10001:10001
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
