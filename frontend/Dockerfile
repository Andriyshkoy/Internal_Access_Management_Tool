FROM node:24-alpine

# Development-only image for local Docker Compose. Production static builds use Dockerfile.prod.
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY index.html tsconfig.json tsconfig.app.json tsconfig.node.json vite.config.ts eslint.config.js ./
COPY src ./src

EXPOSE 5173

CMD ["npm", "run", "dev"]
