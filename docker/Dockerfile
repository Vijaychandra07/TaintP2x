FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3.10 \
    python3.10-venv \
    python3-pip \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN ln -sf /usr/bin/python3.10 /usr/bin/python3 && \
    ln -sf /usr/bin/python3.10 /usr/bin/python

# Install pyre-check (includes Pysa static taint analyzer)
RUN pip3 install --no-cache-dir --upgrade pip && \
    pip3 install --no-cache-dir pyre-check

WORKDIR /workspace

CMD ["pyre", "--version"]
