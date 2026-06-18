FROM python:3.12-slim

WORKDIR /app
ENV BLACKDEV_DB=/data/blackdev.db
RUN mkdir -p /data && chmod 777 /data

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

COPY . .

EXPOSE 7860

CMD ["sh", "-c", "gunicorn -w 2 --threads 4 --timeout 120 -b 0.0.0.0:${PORT:-7860} app:app"]
