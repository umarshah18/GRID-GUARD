FROM python:3.11-slim

WORKDIR /app

# Install dependencies
RUN pip install --no-cache-dir requests

# Copy emulator files
COPY emulator.py /app/emulator.py
COPY meter_state.json /app/meter_state.json

# Create logs directory
RUN mkdir -p /app/logs

# DLMS standard port
EXPOSE 4059

ENV PYTHONUNBUFFERED=1

CMD ["python", "/app/emulator.py"]
