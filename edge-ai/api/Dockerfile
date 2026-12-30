FROM node:22-bookworm-slim AS order-flow
WORKDIR /build/order-flow
COPY order-flow/package.json order-flow/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY order-flow/index.html order-flow/tsconfig.json order-flow/vite.config.ts order-flow/LICENSE ./
COPY order-flow/src ./src
RUN npm run build

FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Text layout for the PDF reports, with Thai word breaks (app/report_pdf.py).
RUN apt-get update && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 && rm -rf /var/lib/apt/lists/*

COPY api/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY api/app ./app
COPY --from=order-flow /build/api/app/static/order-flow ./app/static/order-flow

RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
