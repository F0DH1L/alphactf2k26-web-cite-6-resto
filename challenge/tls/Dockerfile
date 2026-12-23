FROM nginx:1.27-alpine
RUN apk add --no-cache openssl \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
       -subj /CN=localhost \
       -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
       -keyout /etc/nginx/tls.key \
       -out /etc/nginx/tls.crt
COPY nginx.conf /etc/nginx/nginx.conf
