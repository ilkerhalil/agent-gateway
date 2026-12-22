# docker build --build-context sdk=../agent-registry-sdk -t agent-gateway-llm llm
FROM ghcr.io/berriai/litellm:v1.114.2@sha256:bbd6a42197374609fba9da8ca2e4a48d96cae2c60662d94ecd4627fe3481bec3
# The image has no pip; docket needs only pydantic and cryptography, which LiteLLM already ships.
COPY --from=sdk src/docket /app/llm/docket
COPY config.yaml revocation_hook.py /app/llm/
ENV PYTHONPATH=/app/llm \
    LITELLM_OTEL_V2=true \
    OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=NO_CONTENT \
    LITELLM_LOCAL_MODEL_COST_MAP=True
EXPOSE 4000
CMD ["--config", "/app/llm/config.yaml", "--port", "4000"]
