FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir -e .

# Installs Chromium + the OS-level libraries Playwright needs to run it
# headless. This step was previously missing from the Dockerfile, so
# browser-based validation would fail inside the container even though it
# worked on a host machine with a browser already installed.
RUN playwright install --with-deps chromium

COPY configs ./configs

RUN mkdir -p /app/reports /app/screenshots

ENTRYPOINT ["xss-scanner"]
CMD ["--help"]
