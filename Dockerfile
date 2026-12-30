FROM python:3.12-slim

WORKDIR /app

ENV MALLOC_ARENA_MAX=2
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       libstdc++6 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN python -c "import gzip, shutil; f=open('index.html', 'rb'); g=gzip.open('index.html.gz', 'wb', compresslevel=6); shutil.copyfileobj(f,g); g.close(); f.close()"
RUN python -m compileall -q blumi_bot.py fragment backup_db.py && mkdir -p /data

ENV DB_PATH=/data/bot.db
ENV PORT=8080

CMD ["python", "-m", "blumi_bot"]
