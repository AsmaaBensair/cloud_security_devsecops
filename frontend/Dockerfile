# Dockerfile for React frontend
FROM node:20-alpine

WORKDIR /app

# Install dependencies
COPY package.json ./
COPY package-lock.json ./
RUN npm install

# Copy app source
COPY . .

# Build app
RUN npm run build

# Serve with serve
RUN npm install -g serve

EXPOSE 3000
CMD ["serve", "-s", "build", "-l", "3000"]
