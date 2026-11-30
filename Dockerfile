FROM oven/bun:1
WORKDIR /app

# install deps first for better layer caching
COPY package.json ./
RUN bun install

# app code
COPY index.ts db.ts tsconfig.json ./

# Render injects PORT; index.ts reads process.env.PORT
CMD ["bun", "index.ts"]
