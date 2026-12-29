FROM node:20-alpine

WORKDIR /app

COPY package.json README.md LICENSE server.json glama.json ./
COPY bin ./bin
COPY src ./src
COPY vendor ./vendor
COPY scripts ./scripts

USER node

ENTRYPOINT ["node", "bin/cli.js"]
