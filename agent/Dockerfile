FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
        procps \
    && curl -fsSL https://pkg.osquery.io/deb/pubkey.gpg \
        | gpg --dearmor -o /usr/share/keyrings/osquery-archive-keyring.gpg \
    && echo "deb [arch=amd64,arm64 signed-by=/usr/share/keyrings/osquery-archive-keyring.gpg] https://pkg.osquery.io/deb deb main" \
        > /etc/apt/sources.list.d/osquery.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends osquery \
    && mkdir -p /var/osquery /var/log/osquery /etc/osquery \
    && printf 'platform-infra\n' > /etc/infra-lab-endpoint \
    && chmod 0644 /etc/infra-lab-endpoint \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/osquery-enroll.sh
RUN chmod 0755 /usr/local/bin/osquery-enroll.sh

WORKDIR /var/osquery

ENTRYPOINT ["/usr/local/bin/osquery-enroll.sh"]
