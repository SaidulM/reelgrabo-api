FROM python:3.11-slim

RUN apt-get update && apt-get install -y ffmpeg git curl ca-certificates && \
    curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && \
    apt-get install -y nodejs && \
    curl -fsSL https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_linux_amd64 -o /usr/local/bin/wgcf && \
    chmod +x /usr/local/bin/wgcf && \
    curl -fsSL https://github.com/windtf/wireproxy/releases/download/v1.1.3/wireproxy_linux_amd64.tar.gz -o /tmp/wp.tar.gz && \
    tar -xzf /tmp/wp.tar.gz -C /usr/local/bin wireproxy && \
    chmod +x /usr/local/bin/wireproxy && \
    rm -rf /tmp/wp.tar.gz /var/lib/apt/lists/*

WORKDIR /opt/bgutil
RUN git clone --single-branch --depth 1 https://github.com/Brainicism/bgutil-ytdlp-pot-provider.git . && \
    cd server && npm ci && npx tsc

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .

EXPOSE 7860
CMD ["sh", "-c", "mkdir -p /tmp/warp && cd /tmp/warp && (wgcf register --accept-tos && wgcf generate && printf '\\n[Socks5]\\nBindAddress = 127.0.0.1:1080\\n' >> wgcf-profile.conf && wireproxy -c wgcf-profile.conf &) || true; cd /app && node /opt/bgutil/server/build/main.js --port 4416 --host 127.0.0.1 & uvicorn main:app --host 0.0.0.0 --port 7860"]
