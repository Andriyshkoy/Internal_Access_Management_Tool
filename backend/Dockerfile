FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN addgroup --system accesshub && adduser --system --ingroup accesshub accesshub

COPY pyproject.toml ./
RUN pip install --no-cache-dir .

COPY app ./app

EXPOSE 8000

USER accesshub

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
