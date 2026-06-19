FROM node:20-alpine

WORKDIR /app
COPY dist ./dist
COPY server-pure.js ./server-pure.js
COPY package.json ./package.json
COPY node_modules ./node_modules

EXPOSE 8080

CMD ["node", "server-pure.js"]
