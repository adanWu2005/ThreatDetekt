# --- build: only the two PUBLIC Supabase values are baked in (never the service-role key) ---
FROM node:20-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
ARG SUPABASE_URL
ARG SUPABASE_ANON_KEY
ARG DEMO_LOGIN_EMAIL=""
ARG DEMO_LOGIN_PASSWORD=""
ARG DEMO_SIGNUP_ENABLED=""
ARG TURNSTILE_SITE_KEY=""
ENV SUPABASE_URL=$SUPABASE_URL SUPABASE_ANON_KEY=$SUPABASE_ANON_KEY \
    DEMO_LOGIN_EMAIL=$DEMO_LOGIN_EMAIL DEMO_LOGIN_PASSWORD=$DEMO_LOGIN_PASSWORD \
    DEMO_SIGNUP_ENABLED=$DEMO_SIGNUP_ENABLED TURNSTILE_SITE_KEY=$TURNSTILE_SITE_KEY
RUN npm run build

# --- serve: static files + same-origin reverse proxy to the API ---
FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
