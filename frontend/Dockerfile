# SentryWatch dashboard, served by nginx with the API behind it.
#
# Build:  docker build -t sentrywatch-frontend frontend
# Set SENTRYWATCH_API to the backend's address (default http://backend:8000)
# and SENTRYWATCH_LISTEN to where nginx listens (default 8080).

FROM node:26-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# Empty: the dashboard calls the API at its own address, through nginx.
ENV VITE_API_BASE_URL=""
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.31-alpine
ENV SENTRYWATCH_API=http://backend:8000 \
    SENTRYWATCH_LISTEN=8080
# The image's start-up fills in only these variables, leaving nginx's own.
ENV NGINX_ENVSUBST_FILTER=^SENTRYWATCH_
COPY docker/default.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /src/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"]
