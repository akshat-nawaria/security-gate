FROM node:latest
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
COPY .env .env
ENV NODE_ENV=production
ENV JWT_SECRET=k8Rz2vQp9LmX4sTn7WcY
EXPOSE 3000
CMD ["node", "server.js"]
