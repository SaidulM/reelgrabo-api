FROM python:3.11-slim

RUN apt-get update && apt-get install -y ffmpeg git curl ca-certificates && \
    curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && \
    apt-get install -y nodejs && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /opt/bgutil
RUN git clone --single-branch --depth 1 https://github.com/Brainicism/bgutil-ytdlp-pot-provider.git . && \
    cd server && npm ci && npx tsc

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .

EXPOSE 7860
CMD ["sh", "-c", "node /opt/bgutil/server/build/main.js --port 4416 --host 127.0.0.1 & uvicorn main:app --host 0.0.0.0 --port 7860"]
