FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir pycryptodome

COPY . /app

CMD ["python", "-u", "device_client.py"]