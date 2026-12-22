FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TRIAGE_OUT_DIR=/tmp/triage-out

RUN groupadd --system scout && useradd --system --gid scout --create-home scout

WORKDIR /app
COPY --chown=scout:scout bin/scout /app/bin/scout
COPY --chown=scout:scout cloud-triage/triage.py /app/triage.py
RUN chmod 0755 /app/bin/scout /app/triage.py

USER scout

ENTRYPOINT ["python3", "-I", "/app/triage.py"]
