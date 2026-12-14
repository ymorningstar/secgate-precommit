FROM python:3.12-slim

WORKDIR /app
COPY . /app
RUN python -m pip install --no-cache-dir /app

WORKDIR /work
ENTRYPOINT ["secgate"]
CMD ["scan", "."]
