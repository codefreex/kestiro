# The same shop in Flask, Django and FastAPI.
FROM python:3.12
WORKDIR /app
RUN pip install --no-cache-dir flask django fastapi uvicorn gunicorn requests jinja2 'psycopg[binary,pool]'
COPY python /sdk
RUN pip install --no-cache-dir /sdk
COPY testapps/python/ ./
CMD if [ "$FRAMEWORK" = fastapi ]; then exec uvicorn shop:app --host 0.0.0.0 --port 8000 --log-level warning; else exec gunicorn --bind 0.0.0.0:8000 --workers 2 --threads 4 --log-level warning shop:app; fi
