# A shop that is watched by the ordinary OpenTelemetry tools for Python.
FROM python:3.12-slim
RUN pip install -q --root-user-action=ignore flask requests opentelemetry-distro opentelemetry-exporter-otlp opentelemetry-instrumentation-flask
WORKDIR /app
COPY app.py attack.py ./
CMD ["opentelemetry-instrument", "python", "app.py"]
