import { createServer } from 'vite';
import configFn from './vite.config.ts';

const port = Number.parseInt(process.env.PORT || '3000', 10) || 3000;
const host = process.env.HOST || '0.0.0.0';

const config = typeof configFn === 'function' ? await configFn({}) : configFn;
const server = await createServer({
  ...config,
  configFile: false,
  server: {
    ...config.server,
    port,
    host,
    allowedHosts: true,
  },
});

await server.listen();
console.log(`Server ready at http://${host}:${server.config.server.port}`);
