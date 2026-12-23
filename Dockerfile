# policy-service, and the Jira/GitHub tool server with `python -m tool_servers`. Build from here:
#   docker build --build-context contracts=../platform-ops/contracts \
#     --build-context sdk=../agent-registry-sdk --build-context runner=../agent-runner \
#     -t policy-service .
# Run with agent-catalog/tools and docket's grant public keys mounted; see README.md.
ARG PYTHON=python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

FROM ${PYTHON} AS build
RUN pip install --no-cache-dir uv==0.12.17
COPY --from=contracts . /src/platform-ops/contracts
COPY --from=sdk . /src/agent-registry-sdk
COPY --from=runner . /src/agent-runner
WORKDIR /src/agent-gateway
COPY pyproject.toml uv.lock README.md ./
COPY policy-service ./policy-service
COPY tool-servers ./tool-servers
# The dev group names sibling packages that are not in this build; it is not installed.
RUN uv export --frozen --no-dev --no-emit-project --no-emit-local --no-hashes > /tmp/requirements.txt \
 && uv venv /opt/venv \
 && uv pip install --no-sources --python /opt/venv /src/platform-ops/contracts /src/agent-registry-sdk \
      /src/agent-runner -r /tmp/requirements.txt \
 && uv pip install --python /opt/venv --no-deps .

FROM ${PYTHON}
COPY --from=build /opt/venv /opt/venv
ENV PYTHONUNBUFFERED=1
USER 65532:65532
EXPOSE 8402 9402 8421 8422
CMD ["/opt/venv/bin/python", "-m", "policy_service"]
