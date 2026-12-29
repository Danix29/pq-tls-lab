FROM alpine:3.22

RUN apk add --no-cache openssl python3 iproute2 iproute2-tc tcpdump

WORKDIR /lab
COPY pyproject.toml README.md ./
COPY pqtls/ pqtls/
COPY tests/ tests/
COPY scripts/ scripts/
COPY results/ results/

ENTRYPOINT ["python3", "-m", "pqtls"]
