FROM zeek/zeek:lts

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV VIRTUAL_ENV=/opt/venv
ENV PATH="/opt/venv/bin:/usr/local/zeek/bin:${PATH}"

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv python3-pip \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md alembic.ini ./
RUN mkdir -p backend/app ml llm \
    && touch backend/app/__init__.py ml/__init__.py llm/__init__.py
RUN python3 -m venv /opt/venv \
    && pip install --no-cache-dir -e ".[llm]"

COPY backend ./backend
COPY ml ./ml
COPY llm ./llm

EXPOSE 8000

CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
