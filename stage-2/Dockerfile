FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data
WORKDIR /app
COPY app.py /app/app.py
VOLUME ["/data"]
EXPOSE 8080
CMD ["python", "/app/app.py"]
