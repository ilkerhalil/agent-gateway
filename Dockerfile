# policy-service. Build from this folder:
#   docker build --build-context contracts=../platform-ops/contracts \
#     --build-context sdk=../agent-registry-sdk -t policy-service .
# Run with agent-catalog/tools and docket's grant public keys mounted; see README.md.
ARG PYTHON=python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

FROM ${PYTHON} AS build
RUN pip install --no-cache-dir uv==0.12.17
COPY --from=contracts . /src/platform-ops/contracts
COPY --from=sdk . /src/agent-registry-sdk
WORKDIR /src/agent-gateway
COPY pyproject.toml uv.lock README.md ./
COPY policy-service ./policy-service
# The dev group names sibling packages that are not in this build; it is not installed.
RUN uv export --frozen --no-dev --no-emit-project --no-emit-local --no-hashes > /tmp/requirements.txt \
 && uv venv /opt/venv \
 && uv pip install --python /opt/venv /src/platform-ops/contracts /src/agent-registry-sdk \
      -r /tmp/requirements.txt \
 && uv pip install --python /opt/venv --no-deps .

FROM ${PYTHON}
COPY --from=build /opt/venv /opt/venv
ENV PYTHONUNBUFFERED=1
USER 65532:65532
EXPOSE 8402 9402
CMD ["/opt/venv/bin/python", "-m", "policy_service"]
