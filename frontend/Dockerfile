FROM node:22-alpine AS build
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM nginx:1.27-alpine
# The API's address is filled in at start from JACKAL_API_UPSTREAM (the nginx image runs envsubst
# over /etc/nginx/templates), so the same image works in compose and in Kubernetes.
ENV JACKAL_API_UPSTREAM=backend:8000
COPY frontend/nginx.conf /etc/nginx/templates/default.conf.template
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
