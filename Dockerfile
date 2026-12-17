# cg-secscan with the three mandatory scanners, on Linux as in CI.
#   docker build -t cg-secscan .
#   docker run --rm -v "$PWD:/repo" cg-secscan scan --ci --scope changed --base origin/main
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates python3 python3-venv && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/cg-secscan
COPY tools.json package.json ./
RUN python3 -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir "$(node -p "require('./tools.json').semgrep.pip")"
COPY bin bin
COPY src src
COPY rules rules
ENV PATH="/opt/semgrep/bin:${PATH}" CG_SECSCAN_TOOLS_DIR=/opt/tools
RUN node bin/cg-secscan.js tools install
COPY scripts scripts
COPY tests tests
COPY fixtures fixtures
# the mounted repo belongs to another user, which git refuses by default
RUN git config --system --add safe.directory '*'
USER node
WORKDIR /repo
ENTRYPOINT ["node", "/opt/cg-secscan/bin/cg-secscan.js"]
