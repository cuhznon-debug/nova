FROM node:22-bookworm-slim
WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev
COPY server.js voice.js index.html ./
ENV NODE_ENV=production \
    PORT=3000 \
    NOVA_DATA_DIR=/var/data
RUN mkdir -p /var/data && chown -R node:node /var/data /app
USER node
EXPOSE 3000
HEALTHCHECK CMD node -e "fetch('http://localhost:'+process.env.PORT+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node","server.js"]
