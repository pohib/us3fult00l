FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

ENV HOME=/home/aptt \
    XDG_CONFIG_HOME=/home/aptt/.config

ARG APTT_INSTALL_NMAP=0
RUN if [ "$APTT_INSTALL_NMAP" = "1" ]; then \
        apt-get update \
        && apt-get install -y --no-install-recommends nmap libcap2-bin ca-certificates \
        && setcap cap_net_raw+ep "$(command -v nmap)" \
        && rm -rf /var/lib/apt/lists/*; \
    fi

RUN groupadd --system aptt \
    && useradd --system --gid aptt --create-home --home-dir /home/aptt aptt \
    && mkdir -p /home/aptt/.config \
    && chown -R aptt:aptt /home/aptt

COPY pyproject.toml README.md ./
COPY src ./src
COPY migrations ./migrations
COPY alembic.ini ./
COPY knowledge-base ./knowledge-base
COPY assets ./assets

RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir .

USER aptt

EXPOSE 8765

CMD ["aptt", "serve"]
