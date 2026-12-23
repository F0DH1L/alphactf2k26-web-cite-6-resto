FROM nginx:1.27-alpine

COPY nginx.conf /etc/nginx/nginx.conf
COPY default.conf /etc/nginx/conf.d/default.conf
COPY start.sh /start.sh

RUN chmod 0755 /start.sh

USER 10001:10001

EXPOSE 8080

ENTRYPOINT []
CMD ["/start.sh"]
