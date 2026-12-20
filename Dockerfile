FROM python:3.15.3-alpine3.25@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS builder

# Create a non-root user and group
RUN addgroup -S -g 10001 corgis && adduser -S -u 10001 -G corgis haro

WORKDIR /app
# Ensure the working directory has the correct permissions
RUN chown haro:corgis /app

COPY --from=ghcr.io/astral-sh/uv:0.13.5@sha256:32a7bb39b496babbd997b0a39a4d66c126bdaf5661b302bf6f06abda8deca6ff /uv /usr/local/bin/uv

# Switch to non-root user for the remaining steps
USER haro

# Install Python requirements as the non-root user
COPY ./app/requirements.txt ./app/build-constraints.txt ./
RUN uv venv --python=python3.15 /home/haro/.venv && \
    source /home/haro/.venv/bin/activate && \
    uv pip install --require-hashes --compile-bytecode --build-constraints build-constraints.txt --requirements requirements.txt

# Copy the installed packages to a final image
FROM python:3.15.3-alpine3.25@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b

# Remove the unused system pip
RUN --mount=type=bind,source=app/apk-requirements-x86_64.txt,target=/tmp/apk-requirements-x86_64.txt \
    --mount=type=bind,source=app/apk-requirements-aarch64.txt,target=/tmp/apk-requirements-aarch64.txt \
    python -m pip uninstall --yes --root-user-action=ignore pip && \
    packages="$(grep -v '^#' "/tmp/apk-requirements-$(apk --print-arch).txt")" && \
    apk add --no-cache $packages

# Create a non-root user and group in the final image
RUN addgroup -S -g 10001 corgis && adduser -S -u 10001 -G corgis haro

WORKDIR /app

# Copy the installed dependencies from the builder stage
COPY --from=builder /home/haro/.venv /home/haro/.venv

# Copy the main entrypoint
COPY ./app/main.py main.py

# Switch to non-root user for execution
USER 10001:10001

# Image should only run in read-only environment
ENV PYTHONDONTWRITEBYTECODE=1

RUN source /home/haro/.venv/bin/activate

ENTRYPOINT ["/home/haro/.venv/bin/python", "main.py"]

