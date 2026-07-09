FROM node:22-alpine AS build

WORKDIR /app

ARG VITE_APP_NAME=A.T.H.E.N.A.
ARG VITE_APP_SUBTITLE="Network operations dashboard"
ENV VITE_APP_NAME=${VITE_APP_NAME}
ENV VITE_APP_SUBTITLE=${VITE_APP_SUBTITLE}

RUN corepack enable && corepack prepare pnpm@11.9.0 --activate

COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY index.html tsconfig.json tsconfig.node.json vite.config.ts ./
COPY src ./src

RUN pnpm run build

FROM nginx:1.27-alpine

COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80
