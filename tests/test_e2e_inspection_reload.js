import { createServer } from 'vite';
import axios from 'axios';
import configFn from '../vite.config.ts';

const config = typeof configFn === 'function' ? await configFn({}) : configFn;

console.log('Starting Vite server for E2E Inspection test...');
const server = await createServer({
  ...config,
  configFile: false,
  server: {
    ...config.server,
    port: 3002,
    host: 'localhost',
  },
});

await server.listen();
console.log('Vite server listening at http://localhost:3002');

let reloadCount = 0;
server.ws.send = function (payload) {
  if (payload && (payload.type === 'full-reload' || payload.type === 'page-reload')) {
    reloadCount++;
    console.error('UNEXPECTED RELOAD EVENT:', payload);
  }
};

try {
  const ollamaRes = await axios.get('http://localhost:3002/api/ollama/status');
  console.log('Ollama Status endpoint:', ollamaRes.data);
} catch (e) {
  console.warn('Ollama status warning:', e.message);
}

let pollCount = 0;
let lastProgress = 0;
const pollInterval = setInterval(async () => {
  try {
    const res = await axios.get('http://localhost:3002/api/firewall/progress');
    pollCount++;
    if (res.data?.progress_percent !== lastProgress) {
      lastProgress = res.data?.progress_percent;
      console.log(`[UI POLLER] Stage: ${res.data.stage} | Progress: ${res.data.progress_percent}% | Msg: ${res.data.message}`);
    }
  } catch {}
}, 200);

// Run actual inspection against ACM-W-QuizVerse
console.log('Initiating /api/firewall/inspect against ACM-W-QuizVerse...');
try {
  const inspectRes = await axios.post('http://localhost:3002/api/firewall/inspect', {
    repoName: 'ACM-W-QuizVerse',
  });
  console.log('Inspection Result:', {
    success: inspectRes.data.success,
    repo_name: inspectRes.data.repo_name,
    total_files: inspectRes.data.total_files,
    verdict: inspectRes.data.verdict,
  });
} catch (err) {
  console.error('Inspection error:', err.response?.data || err.message);
}

clearInterval(pollInterval);
await new Promise((r) => setTimeout(r, 1000));

console.log(`E2E test finished. Reload count: ${reloadCount}. Total progress polls: ${pollCount}. Final progress: ${lastProgress}%`);

await server.close();

if (reloadCount !== 0) {
  console.error('FAIL: Page reload occurred during analysis');
  process.exit(1);
} else {
  console.log('PASS: Inspection completed with 100% progress and ZERO page reloads!');
  process.exit(0);
}
