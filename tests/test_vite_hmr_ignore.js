import { createServer } from 'vite';
import fs from 'fs';
import path from 'path';
import configFn from '../vite.config.ts';

const config = typeof configFn === 'function' ? await configFn({}) : configFn;

console.log('Starting test Vite server on port 3001...');
const server = await createServer({
  ...config,
  configFile: false,
  server: {
    ...config.server,
    port: 3001,
    host: 'localhost',
  },
});

await server.listen();
console.log('Test Vite server ready at http://localhost:3001');

let reloadCount = 0;
const reloadEvents = [];

const originalWsSend = server.ws.send;
server.ws.send = function (payload) {
  if (payload && (payload.type === 'full-reload' || payload.type === 'page-reload')) {
    reloadCount++;
    reloadEvents.push(payload);
    console.error('DETECTED UNEXPECTED RELOAD EVENT:', payload);
  }
  return originalWsSend.apply(this, arguments);
};

const progressFile = path.resolve(process.cwd(), '.pipeline_progress.json');

console.log('Performing 15 rapid writes to .pipeline_progress.json...');
for (let i = 1; i <= 15; i++) {
  const content = JSON.stringify(
    {
      timestamp: Date.now() / 1000,
      stage: 'LLM_DEEP_ANALYSIS',
      message: `Analyzing file ${i}/15...`,
      repo_name: 'test_repo',
      current_file: `src/component_${i}.tsx`,
      files_analyzed: i,
      total_files: 15,
      findings_count: Math.floor(i / 2),
      ollama_status: 'ANALYZING',
      progress_percent: Math.round((i / 15) * 100),
    },
    null,
    2
  );
  fs.writeFileSync(progressFile, content, 'utf-8');
  await new Promise((r) => setTimeout(r, 80));
}

// Wait 1.5 seconds for any delayed watcher events
await new Promise((r) => setTimeout(r, 1500));

console.log(`Test completed. Total full-reload events triggered: ${reloadCount}`);

if (reloadCount === 0) {
  console.log('SUCCESS: .pipeline_progress.json changes triggered ZERO page reloads!');
} else {
  console.error(`FAILURE: ${reloadCount} page reloads were triggered:`, reloadEvents);
}

await server.close();

if (reloadCount !== 0) {
  process.exit(1);
} else {
  process.exit(0);
}
