FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir flask pycryptodome requests

COPY . /app

CMD ["python", "-u", "attacker_dashboard.py"]