"""One execute_tool span per decision. No arguments, results or tokens ever go into it."""

import os
import uuid
from collections.abc import Mapping

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator


def tracer_provider(exporter: SpanExporter | None = None) -> TracerProvider:
    provider = TracerProvider(resource=Resource.create({"service.name": "policy-service"}))
    if exporter is None and os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        exporter = OTLPSpanExporter()
    if exporter is not None:
        provider.add_span_processor(BatchSpanProcessor(exporter))
    return provider


def record_decision(
    tracer: trace.Tracer,
    headers: Mapping[str, str],
    *,
    run_id: str,
    tool: str,
    decision: str,
    rule: int | None,
) -> None:
    context = TraceContextTextMapPropagator().extract(dict(headers))
    attributes: dict[str, str | int] = {
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.tool.name": tool,
        # agentgateway does not expose the JSON-RPC id to the authorization call.
        "gen_ai.tool.call.id": uuid.uuid4().hex,
        "platform.run.id": run_id,
        "platform.policy.decision": decision,
    }
    if rule is not None:
        attributes["platform.policy.rule"] = rule
    with tracer.start_as_current_span(
        f"execute_tool {tool}", context=context, attributes=attributes
    ):
        pass
