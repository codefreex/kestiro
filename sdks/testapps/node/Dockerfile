# The same shop in Express, Fastify, NestJS and Next.js.
FROM node:22
WORKDIR /app
COPY testapps/node/package.json ./
RUN npm install --no-audit --no-fund
COPY testapps/node/ ./
COPY node /sdk
COPY spec /spec
RUN mkdir -p node_modules/@kestiro && ln -s /sdk node_modules/@kestiro/protect
RUN ln -s /app/node_modules next/node_modules && cd next && NEXT_TELEMETRY_DISABLED=1 DATABASE_URL=x npx next build
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
CMD if [ "$FRAMEWORK" = next ]; then cd next && exec node --require @kestiro/protect/register node_modules/next/dist/bin/next start -p 8000; else exec node --require @kestiro/protect/register app.mjs; fi
