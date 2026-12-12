FROM eclipse-temurin:21-jdk-jammy

# Install python and dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    wget \
    unzip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt

# Download and extract Ghidra 11.4.3 (official 11.x with native PyGhidra on OpenJDK 21)
ENV GHIDRA_VERSION=11.4.3_PUBLIC
ENV GHIDRA_DATE=20251203
ENV GHIDRA_RELEASE=ghidra_11.4.3_PUBLIC_20251203.zip
ENV GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.4.3_build/${GHIDRA_RELEASE}

RUN wget -q ${GHIDRA_URL} && \
    unzip -q ${GHIDRA_RELEASE} && \
    rm ${GHIDRA_RELEASE} && \
    mv ghidra_11.4.3_PUBLIC ghidra

ENV GHIDRA_INSTALL_DIR=/opt/ghidra

# Setup Python environment
WORKDIR /app
RUN python3 -m venv /app/venv
ENV PATH="/app/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir \
      /opt/ghidra/Ghidra/Features/PyGhidra/pypkg/dist/jpype1-1.5.2-cp310-cp310-manylinux_2_17_x86_64.manylinux2014_x86_64.whl \
      /opt/ghidra/Ghidra/Features/PyGhidra/pypkg/dist/pyghidra-2.2.1-py3-none-any.whl

# Create export directory
RUN mkdir -p /app/quarantine/exports

COPY app /app/app

EXPOSE 8001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
