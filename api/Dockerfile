FROM debian:bookworm-slim
# iputils-ping es necesario para que el endpoint /ping funcione
RUN apt-get update && \
    apt-get install -y python3 python3-flask python3-jwt iputils-ping libcap2-bin && \
    rm -rf /var/lib/apt/lists/*

# HARDENING: quitar la file-capability cap_net_raw del binario ping. Con
# no-new-privileges, ejecutar un binario con capabilities da EPERM; sin la
# capability, ping usa ICMP sin privilegios via sysctl net.ipv4.ping_group_range.
RUN setcap -r /usr/bin/ping || true

# HARDENING (Fase 3): usuario no-root dedicado y permisos de directorios.
# /var/log/api se crea con dueno appuser para que el volumen (vacio en el
# primer montaje) herede esa propiedad y la API pueda escribir sin ser root.
RUN useradd --system --uid 1000 --create-home --shell /usr/sbin/nologin appuser && \
    mkdir -p /app /var/log/api && \
    chown -R appuser:appuser /app /var/log/api

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY --chown=appuser:appuser app.py .

USER appuser
EXPOSE 5000
CMD ["python3", "app.py"]
