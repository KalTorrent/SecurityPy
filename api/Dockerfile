FROM debian:bookworm-slim
# iputils-ping es necesario para que el endpoint /ping (y su inyeccion) funcione
RUN apt-get update && \
    apt-get install -y python3 python3-flask iputils-ping && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py .
EXPOSE 5000
CMD ["python3", "app.py"]