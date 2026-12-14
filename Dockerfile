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

ARG APTT_INSTALL_SUBFINDER=0
ARG TARGETARCH
RUN if [ "$APTT_INSTALL_SUBFINDER" = "1" ]; then \
        case "$TARGETARCH" in \
            amd64) archive="subfinder_2.17.0_linux_amd64.zip"; checksum="a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37" ;; \
            arm64) archive="subfinder_2.17.0_linux_arm64.zip"; checksum="24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190" ;; \
            *) echo "Subfinder image build does not support TARGETARCH=$TARGETARCH" >&2; exit 1 ;; \
        esac; \
        apt-get update \
        && apt-get install -y --no-install-recommends ca-certificates curl unzip \
        && curl --fail --location --silent --show-error \
            "https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/$archive" \
            --output /tmp/subfinder.zip \
        && echo "$checksum  /tmp/subfinder.zip" | sha256sum --check --status \
        && unzip -p /tmp/subfinder.zip subfinder > /usr/local/bin/subfinder \
        && chmod 0755 /usr/local/bin/subfinder \
        && subfinder -version \
        && rm -f /tmp/subfinder.zip \
        && apt-get purge -y --auto-remove curl unzip \
        && rm -rf /var/lib/apt/lists/*; \
    fi

ARG APTT_INSTALL_HTTPX=0
RUN if [ "$APTT_INSTALL_HTTPX" = "1" ]; then \
        case "$TARGETARCH" in \
            amd64) archive="httpx_1.13.1_linux_amd64.zip"; checksum="04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866" ;; \
            arm64) archive="httpx_1.13.1_linux_arm64.zip"; checksum="b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91" ;; \
            *) echo "HTTPX image build does not support TARGETARCH=$TARGETARCH" >&2; exit 1 ;; \
        esac; \
        apt-get update \
        && apt-get install -y --no-install-recommends ca-certificates curl unzip \
        && curl --fail --location --silent --show-error \
            "https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/$archive" \
            --output /tmp/httpx.zip \
        && echo "$checksum  /tmp/httpx.zip" | sha256sum --check --status \
        && unzip -p /tmp/httpx.zip httpx > /usr/local/bin/pd-httpx \
        && chmod 0755 /usr/local/bin/pd-httpx \
        && pd-httpx -version \
        && rm -f /tmp/httpx.zip \
        && apt-get purge -y --auto-remove curl unzip \
        && rm -rf /var/lib/apt/lists/*; \
    fi

ARG APTT_INSTALL_DNSX=0
RUN if [ "$APTT_INSTALL_DNSX" = "1" ]; then \
        case "$TARGETARCH" in \
            amd64) archive="dnsx_1.3.1_linux_amd64.zip"; checksum="438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533" ;; \
            arm64) archive="dnsx_1.3.1_linux_arm64.zip"; checksum="dd657dd1ccee5e137eca2dbad0e97dbd067555f744adb97efcda774f1b2fbde1" ;; \
            *) echo "dnsx image build does not support TARGETARCH=$TARGETARCH" >&2; exit 1 ;; \
        esac; \
        apt-get update \
        && apt-get install -y --no-install-recommends ca-certificates curl unzip \
        && curl --fail --location --silent --show-error \
            "https://github.com/projectdiscovery/dnsx/releases/download/v1.3.1/$archive" \
            --output /tmp/dnsx.zip \
        && echo "$checksum  /tmp/dnsx.zip" | sha256sum --check --status \
        && unzip -p /tmp/dnsx.zip dnsx > /usr/local/bin/dnsx \
        && chmod 0755 /usr/local/bin/dnsx \
        && dnsx -version \
        && rm -f /tmp/dnsx.zip \
        && apt-get purge -y --auto-remove curl unzip \
        && rm -rf /var/lib/apt/lists/*; \
    fi


ARG APTT_INSTALL_NUCLEI=0
RUN if [ "$APTT_INSTALL_NUCLEI" = "1" ]; then \
        case "$TARGETARCH" in \
            amd64) archive="nuclei_3.11.1_linux_amd64.zip"; checksum="ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6" ;; \
            arm64) archive="nuclei_3.11.1_linux_arm64.zip"; checksum="8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07" ;; \
            *) echo "Nuclei image build does not support TARGETARCH=$TARGETARCH" >&2; exit 1 ;; \
        esac; \
        apt-get update \
        && apt-get install -y --no-install-recommends ca-certificates curl unzip \
        && curl --fail --location --silent --show-error \
            "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/$archive" \
            --output /tmp/nuclei.zip \
        && echo "$checksum  /tmp/nuclei.zip" | sha256sum --check --status \
        && unzip -p /tmp/nuclei.zip nuclei > /usr/local/bin/nuclei \
        && chmod 0755 /usr/local/bin/nuclei \
        && nuclei -version \
        && rm -f /tmp/nuclei.zip \
        && apt-get purge -y --auto-remove curl unzip \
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