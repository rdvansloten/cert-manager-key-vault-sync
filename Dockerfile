FROM python:3.15.1-alpine3.24@sha256:54448f67d7c31c39e5cdd3ea2d6382395ce142806c284425f8e897d78a0465b3 AS builder

# Create a non-root user and group
RUN addgroup -S -g 10001 corgis && adduser -S -u 10001 -G corgis haro

WORKDIR /app
# Ensure the working directory has the correct permissions
RUN chown haro:corgis /app

COPY --from=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f /uv /usr/local/bin/uv

# Switch to non-root user for the remaining steps
USER haro

# Install Python requirements as the non-root user
COPY ./app/requirements.txt ./app/build-constraints.txt ./
RUN uv venv --python=python3.15 /home/haro/.venv && \
    source /home/haro/.venv/bin/activate && \
    uv pip install --require-hashes --compile-bytecode --build-constraints build-constraints.txt --requirements requirements.txt

# Copy the installed packages to a final image
FROM python:3.15.1-alpine3.24@sha256:54448f67d7c31c39e5cdd3ea2d6382395ce142806c284425f8e897d78a0465b3

# Remove the unused system pip
RUN python -m pip uninstall --yes --root-user-action=ignore pip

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

