FROM python:3.12-slim

# Create a non-root user
RUN useradd -m -s /bin/bash sandbox

# Install required decoding/analysis libraries
RUN pip install --no-cache-dir \
    pycryptodome \
    pefile \
    capstone

# Setup directories for mounting
RUN mkdir -p /in /out && \
    chown sandbox:sandbox /in /out && \
    chmod 555 /in && \
    chmod 777 /out

USER sandbox
WORKDIR /tmp

# Default command just keeps it alive if needed, but usually overridden by run
CMD ["python3", "-c", "import sys; print('Sandbox ready.'); sys.exit(0)"]
