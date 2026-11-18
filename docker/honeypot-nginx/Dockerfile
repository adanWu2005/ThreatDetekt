FROM nginx:1.27-alpine

COPY nginx.conf /etc/nginx/nginx.conf
COPY index.html /usr/share/nginx/html/index.html

# Log directory shared with the telemetry ingestor via a named volume.
RUN mkdir -p /var/log/nginx/honeypot

EXPOSE 80
