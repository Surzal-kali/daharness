FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/daharness-venv/bin:$PATH

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        amass \
        build-essential \
        ca-certificates \
        curl \
        exploitdb \
        ffuf \
        git \
        hashcat \
        hydra \
        jadx \
        ldap-utils \
        masscan \
        metasploit-framework \
        nmap \
        openssl \
        postgresql \
        python3 \
        python3-dev \
        python3-venv \
        radare2 \
        sqlmap \
        wordlists \
        zaproxy \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace/daharness
COPY . /workspace/daharness/
COPY container-entrypoint.sh /usr/local/bin/daharness-container-entrypoint

RUN python3 -m venv /opt/daharness-venv \
    && pip install --no-cache-dir \
        -e '/workspace/daharness[jupyter,db]' \
        'jupyter_server==2.21.1' \
    && python3 tool_repl.py --install-kernelspec \
    && (getent group daharness >/dev/null || groupadd --system daharness) \
    && install -D -m 0755 packaging/bin/daharness-pg /usr/local/bin/daharness-pg \
    && install -d -m 0755 /usr/share/daharness/postgres \
    && cp -a packaging/postgres/init /usr/share/daharness/postgres/init \
    && chmod 0755 /usr/local/bin/daharness-container-entrypoint
