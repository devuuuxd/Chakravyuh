import { createServer } from 'vite';
import configFn from './vite.config.ts';

const config = typeof configFn === 'function' ? await configFn({}) : configFn;
const server = await createServer({
  ...config,
  configFile: false,
  server: {
    ...config.server,
    port: 3000,
    host: '0.0.0.0',
  },
});

await server.listen();
console.log(`Server ready at http://localhost:${server.config.server.port}`);
