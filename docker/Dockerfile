FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml ./
COPY src/ src/
RUN pip install --no-cache-dir .

COPY config/config.example.yaml config/config.example.yaml
COPY config/logging.yaml config/logging.yaml

ENTRYPOINT ["sentinel"]
CMD ["scan"]
