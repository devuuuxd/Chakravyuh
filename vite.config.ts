import dotenv from 'dotenv';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import fs from 'fs';
import { execFile, spawn } from 'child_process';
import util from 'util';
import JSZip from 'jszip';
import axios from 'axios';
import { defineConfig } from 'vite';
import type { Plugin } from 'vite';

const execFilePromise = util.promisify(execFile);

const DEFAULT_FIREWALL_TIMEOUT_MS = 900000;
const PROVIDER_CACHE_TTL_MS = 5 * 60 * 1000;
let cachedProviderStatus: { timestamp: number; payload: string } | null = null;

function convertToWslPath(winPath: string): string {
  return winPath.replace(/^([A-Za-z]):/, (_, drive) => `/mnt/${drive.toLowerCase()}`).replace(/\\/g, '/');
}

async function callFirewallApi(args: string[], envOverrides?: Record<string, string>): Promise<any> {
  const isWsl = process.env.USE_WSL === 'true' || process.env.PYTHON_EXEC === 'wsl';
  const pythonCmd = process.env.PYTHON_EXEC || (process.platform === 'win32' ? 'python' : 'python3');
  const projectRoot = process.cwd();
  const timeoutMs = process.env.FIREWALL_TIMEOUT_MS
    ? parseInt(process.env.FIREWALL_TIMEOUT_MS, 10)
    : DEFAULT_FIREWALL_TIMEOUT_MS;

  const startTime = Date.now();
  const startIso = new Date().toISOString();

  let cmdToRun = pythonCmd;
  let cmdArgs = ['-m', 'firewall.api', ...args];

  if (isWsl) {
    cmdToRun = 'wsl.exe';
    cmdArgs = ['python3', '-m', 'firewall.api', ...args];
  }

  console.log(`[Firewall API START]`);
  console.log(`  Timestamp:  ${startIso}`);
  console.log(`  Executable: ${cmdToRun}`);
  console.log(`  Arguments:  ${cmdArgs.join(' ')}`);
  console.log(`  Cwd:        ${projectRoot}`);
  console.log(`  Timeout:    ${timeoutMs} ms`);
  console.log(`  Mode:       ${isWsl ? 'WSL Bridge' : 'Native Python'}`);

  try {
    const envVars: NodeJS.ProcessEnv = {
      ...process.env,
      ...envOverrides,
      PYTHONIOENCODING: 'utf-8',
      PYTHONUNBUFFERED: '1',
      PYTHONPATH: isWsl ? convertToWslPath(projectRoot) : projectRoot,
    };

    const { stdout, stderr } = await new Promise<{ stdout: string; stderr: string }>((resolve, reject) => {
      const child = spawn(cmdToRun, cmdArgs, {
        cwd: projectRoot,
        env: envVars,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let outBuf = '';
      let errBuf = '';
      let settled = false;

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try {
          child.kill('SIGTERM');
        } catch {}
        const err: any = new Error(`Timed out after ${timeoutMs}ms`);
        err.killed = true;
        err.code = 'ETIMEDOUT';
        err.stderr = errBuf;
        reject(err);
      }, timeoutMs);

      child.stdout.on('data', (chunk: Buffer) => {
        outBuf += chunk.toString('utf-8');
      });
      child.stderr.on('data', (chunk: Buffer) => {
        const text = chunk.toString('utf-8');
        errBuf += text;
        // Stream live Python progress/AI logs straight to terminal
        process.stderr.write(text);
      });
      child.on('error', (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      });
      child.on('close', (code) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (code === 0) {
          resolve({ stdout: outBuf, stderr: errBuf });
        } else {
          const err: any = new Error(`Exited with code ${code}`);
          err.stderr = errBuf;
          reject(err);
        }
      });
    });

    const duration = Date.now() - startTime;
    console.log(`[Firewall API COMPLETE] duration=${duration}ms stdout_len=${stdout.length}`);

    const trimmed = stdout.trim();
    if (!trimmed) {
      throw new Error('Firewall process returned empty output');
    }

    try {
      return JSON.parse(trimmed);
    } catch (parseErr: any) {
      // Find JSON object if wrapped with logs
      const match = trimmed.match(/\{[\s\S]*\}/);
      if (match) {
        return JSON.parse(match[0]);
      }
      throw new Error(`Malformed JSON output from firewall process: ${parseErr.message}`);
    }
  } catch (err: any) {
    const duration = Date.now() - startTime;
    const isTimeout = err.killed && (err.signal === 'SIGTERM' || err.code === 'ETIMEDOUT');
    console.error(`[Firewall API ERROR]`);
    console.error(`  Duration: ${duration} ms`);
    console.error(`  Killed:   ${err.killed}`);
    console.error(`  Signal:   ${err.signal}`);
    console.error(`  Code:     ${err.code}`);
    console.error(`  Stderr:   ${err.stderr || ''}`);
    console.error(`  Message:  ${err.message}`);

    if (isTimeout) {
      throw new Error(`Firewall analysis timed out after ${Math.round(timeoutMs / 1000)}s.`);
    }
    throw new Error(err.stderr || err.message || 'Firewall process execution failed');
  }
}

const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;

function isSafeRepoSegment(segment: string): boolean {
  return Boolean(
    segment &&
    segment !== '.' &&
    segment !== '..' &&
    !segment.startsWith('-') &&
    SAFE_SEGMENT_RE.test(segment)
  );
}

function isPathInside(childPath: string, parentDir: string): boolean {
  const rel = path.relative(path.resolve(parentDir), path.resolve(childPath));
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

async function getLocalGitCommit(repoDir: string): Promise<string | null> {
  const projectRoot = process.cwd();
  if (
    !isPathInside(repoDir, path.resolve(projectRoot, 'temp')) &&
    !isPathInside(repoDir, path.resolve(projectRoot, 'temp-codes'))
  ) {
    return null;
  }
  if (!fs.existsSync(path.join(repoDir, '.git'))) return null;
  try {
    const { stdout } = await execFilePromise('git', ['-C', repoDir, 'rev-parse', 'HEAD'], {
      timeout: 5000,
    });
    const sha = stdout.trim();
    return /^[0-9a-f]{40}$/i.test(sha) ? sha.toLowerCase() : null;
  } catch {
    return null;
  }
}

async function isLocalRepoClean(repoDir: string): Promise<boolean> {
  try {
    const { stdout } = await execFilePromise('git', ['-C', repoDir, 'status', '--porcelain'], {
      timeout: 5000,
    });
    return stdout.trim() === '';
  } catch {
    return false;
  }
}

function validateMutatingRequest(req: any, res: any): boolean {
  const origin = req.headers.origin as string | undefined;
  const secFetchSite = req.headers['sec-fetch-site'] as string | undefined;
  if (origin && !isAllowedOrigin(origin)) {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ success: false, error: 'FORBIDDEN ORIGIN' }));
    return false;
  }
  if (secFetchSite === 'cross-site') {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ success: false, error: 'CROSS-SITE REQUEST BLOCKED' }));
    return false;
  }
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (!ct.includes('application/json')) {
    res.statusCode = 415;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ success: false, error: 'CONTENT-TYPE MUST BE APPLICATION/JSON' }));
    return false;
  }
  return true;
}

const MAX_ZIP_BYTES = 100 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 20000;
const MAX_ZIP_UNCOMPRESSED_BYTES = 250 * 1024 * 1024;

async function getRemoteGitCommit(gitUrl: string, branch?: string): Promise<string | null> {
  try {
    const ref = branch ? `refs/heads/${branch}` : 'HEAD';
    const { stdout } = await execFilePromise(
      'git',
      ['-c', 'credential.helper=', 'ls-remote', gitUrl, ref],
      {
        timeout: 8000,
        env: {
          ...process.env,
          GIT_TERMINAL_PROMPT: '0',
          GIT_ASKPASS: '',
          GCM_INTERACTIVE: 'never',
        },
      }
    );
    const firstLine = stdout.trim().split(/\r?\n/)[0] || '';
    const sha = firstLine.split(/\s+/)[0] || '';
    return /^[0-9a-f]{40}$/i.test(sha) ? sha.toLowerCase() : null;
  } catch {
    return null;
  }
}

async function removeRepoTempCopies(repoName: string): Promise<boolean> {
  if (!isSafeRepoSegment(repoName)) return false;
  const projectRoot = process.cwd();
  const targets = [
    { parent: path.resolve(projectRoot, 'temp-codes'), dir: path.resolve(projectRoot, 'temp-codes', repoName) },
    { parent: path.resolve(projectRoot, 'temp'), dir: path.resolve(projectRoot, 'temp', repoName) },
  ];
  let removedAny = false;
  for (const { parent, dir } of targets) {
    if (!isPathInside(dir, parent)) continue;
    try {
      if (fs.existsSync(dir)) {
        await fs.promises.rm(dir, { recursive: true, force: true });
        removedAny = true;
      }
    } catch (err: any) {
      console.warn('[Cleanup Warning] Failed to remove temp directory:', dir, err?.message || err);
    }
  }
  return removedAny;
}

function isAllowedOrigin(origin: string | undefined): boolean {
  if (!origin) return false;
  try {
    const parsed = new URL(origin);
    return parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

function parseGitHubUrl(input: string): { owner: string; repo: string; branch?: string } | null {
  if (!input || typeof input !== 'string') return null;
  let clean = input.trim();

  clean = clean.replace(/^(https?:\/\/)?(www\.)?github\.com\//i, '');
  clean = clean.replace(/^git@github\.com:/i, '');
  clean = clean.replace(/\.git$/i, '');
  clean = clean.replace(/^\/+|\/+$/g, '');

  const parts = clean.split('/');
  if (parts.length >= 2) {
    const owner = parts[0];
    const repo = parts[1];
    let branch: string | undefined = undefined;

    if (parts.length >= 4 && parts[2] === 'tree') {
      branch = parts.slice(3).join('/');
      if (branch.startsWith('-') || branch.includes('..')) {
        return null;
      }
    }

    if (isSafeRepoSegment(owner) && isSafeRepoSegment(repo)) {
      return { owner, repo, branch };
    }
  }

  return null;
}

function readRequestBody(req: any): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    let data = '';
    req.on('data', (chunk: any) => {
      data += chunk;
    });
    req.on('end', () => resolve(data));
    req.on('error', reject);
  });
}

function githubDownloaderPlugin(): Plugin {
  return {
    name: 'github-downloader-plugin',
    configureServer(server) {
      server.middlewares.use(async (req, res, next) => {
        const rawUrl = req.originalUrl || req.url || '';
        const reqPath = rawUrl.split('?')[0].replace(/\/+$/, '');

        // Restrict CORS to localhost origins only
        const reqOrigin = req.headers.origin;
        if (isAllowedOrigin(reqOrigin)) {
          res.setHeader('Access-Control-Allow-Origin', reqOrigin as string);
          res.setHeader('Vary', 'Origin');
        }
        res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

        if (req.method === 'OPTIONS') {
          res.statusCode = 200;
          res.end();
          return;
        }

        // Live Ollama Status Endpoint
        if (reqPath === '/api/ollama/status' && (req.method === 'GET' || req.method === 'POST')) {
          dotenv.config({ path: path.resolve(process.cwd(), '.env') });
          const forceRefresh = rawUrl.includes('refresh=1');
          if (!forceRefresh && cachedProviderStatus && Date.now() - cachedProviderStatus.timestamp < PROVIDER_CACHE_TTL_MS) {
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(cachedProviderStatus.payload);
            return;
          }

          if (process.env.DISABLE_OLLAMA === '1' || process.env.DISABLE_OLLAMA === 'true') {
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(
              JSON.stringify({
                available: false,
                status: 'DISABLED',
                mode: 'none',
                model: 'Static-Only Mode (No LLM)',
                models: [],
                model_options: [],
                provider_notes: ['AI models disabled via DISABLE_OLLAMA.'],
                inference_mode: 'STATIC_ONLY',
              })
            );
            return;
          }

          const modelOptions: Array<{
            id: string;
            label: string;
            provider: 'local' | 'cloud' | 'openrouter';
            isFree?: boolean;
          }> = [];
          const providerNotes: string[] = [];
          let activeMode: 'local' | 'cloud' | 'openrouter' | 'none' = 'none';

          try {
            const ollamaBase = (process.env.OLLAMA_BASE || 'http://localhost:11434').replace(/\/+$/, '');
            const ollamaRes = await axios.get(`${ollamaBase}/api/tags`, { timeout: 2500 });
            const localNames: string[] = (ollamaRes.data?.models || [])
              .map((m: any) => String(m?.name || '').trim())
              .filter(Boolean);
            for (const name of localNames) {
              modelOptions.push({ id: name, label: name, provider: 'local', isFree: true });
            }
            if (localNames.length > 0) activeMode = 'local';
          } catch {
            // Local Ollama not running
          }

          const cloudKey = (process.env.OLLAMA_API_KEY || '').trim();
          if (cloudKey && !cloudKey.startsWith('your_')) {
            const cloudBase = (process.env.OLLAMA_CLOUD_BASE || 'https://ollama.com').replace(/\/+$/, '');
            const defaultCloudModel = process.env.OLLAMA_CLOUD_MODEL || 'gemma4:31b';
            try {
              const probeRes = await axios.post(
                `${cloudBase}/api/chat`,
                {
                  model: defaultCloudModel,
                  messages: [{ role: 'user', content: 'ok' }],
                  stream: false,
                  options: { num_predict: 1 },
                },
                {
                  headers: { Authorization: `Bearer ${cloudKey}` },
                  timeout: 7000,
                  validateStatus: () => true,
                }
              );
              if (probeRes.status === 200) {
                let cloudModels: string[] = [defaultCloudModel];
                try {
                  const cloudRes = await axios.get(`${cloudBase}/api/tags`, {
                    headers: { Authorization: `Bearer ${cloudKey}` },
                    timeout: 4000,
                  });
                  const parsedModels: string[] = (cloudRes.data?.models || [])
                    .map((m: any) => String(m?.name || '').trim())
                    .filter(Boolean);
                  if (parsedModels.length > 0) cloudModels = parsedModels;
                } catch {
                  // Keep defaultCloudModel if tags lookup fails
                }
                for (const name of cloudModels) {
                  modelOptions.push({ id: name, label: name, provider: 'cloud' });
                }
                if (activeMode === 'none') activeMode = 'cloud';
              } else if (probeRes.status === 402) {
                providerNotes.push('Ollama Cloud hidden (402 Payment Required — no credits).');
              } else if (probeRes.status === 401 || probeRes.status === 403) {
                providerNotes.push(`Ollama Cloud hidden (${probeRes.status} Unauthorized).`);
              } else {
                providerNotes.push(`Ollama Cloud hidden (HTTP ${probeRes.status} on usability probe).`);
              }
            } catch {
              providerNotes.push('Ollama Cloud hidden (probe unreachable).');
            }
          }

          const openRouterKey = (process.env.OPENROUTER_API_KEY || '').trim();
          if (openRouterKey && !openRouterKey.startsWith('your_')) {
            const orBase = (process.env.OPENROUTER_BASE || 'https://openrouter.ai/api/v1').replace(/\/+$/, '');
            try {
              const keyRes = await axios.get(`${orBase}/key`, {
                headers: { Authorization: `Bearer ${openRouterKey}` },
                timeout: 5000,
                validateStatus: () => true,
              });
              if (keyRes.status === 401 || keyRes.status === 403) {
                providerNotes.push(`OpenRouter hidden (${keyRes.status} Unauthorized key).`);
              } else {
                const keyData = keyRes.data?.data || {};
                const isFreeTier = Boolean(keyData.is_free_tier);
                const limitRemaining = keyData.limit_remaining;
                const freeQuota = keyData.free_model_daily_requests;
                const freeRemaining =
                  freeQuota && typeof freeQuota.remaining === 'number' ? freeQuota.remaining : null;
                const canUsePaid =
                  !isFreeTier && (limitRemaining === null || limitRemaining === undefined || Number(limitRemaining) > 0);
                const canUseFree = freeRemaining === null || freeRemaining > 0;

                if (isFreeTier && freeRemaining !== null) {
                  providerNotes.push(
                    `OpenRouter free tier: ${freeRemaining} free requests left today (paid models hidden).`
                  );
                } else if (!canUsePaid) {
                  providerNotes.push('OpenRouter: no paid credits remaining (showing free models only).');
                }

                const orRes = await axios.get(`${orBase}/models/user`, {
                  headers: { Authorization: `Bearer ${openRouterKey}` },
                  timeout: 8000,
                });
                const list = Array.isArray(orRes.data?.data) ? orRes.data.data : [];
                const usable = list
                  .map((m: any) => {
                    const id = String(m?.id || '').trim();
                    if (!id) return null;
                    if (id.endsWith(':batch') || id.endsWith(':extended')) return null;
                    const outMods = m?.architecture?.output_modalities;
                    if (Array.isArray(outMods) && outMods.length > 0 && !outMods.includes('text')) return null;

                    const p = m?.pricing;
                    const promptNum = p ? Number(p.prompt) : NaN;
                    const compNum = p ? Number(p.completion) : NaN;
                    const isFree = id.endsWith(':free') || (promptNum === 0 && compNum === 0);
                    const isDynamic = promptNum === -1 || compNum === -1;

                    if (isFree && !canUseFree) return null;
                    if (!isFree && !canUsePaid) return null;
                    if (isDynamic && !canUsePaid) return null;

                    const tag = isFree ? 'FREE' : isDynamic ? 'ROUTER' : 'PAID';
                    return { id, label: `${id} (${tag})`, isFree };
                  })
                  .filter(Boolean) as Array<{ id: string; label: string; isFree: boolean }>;

                usable.sort((a, b) => Number(b.isFree) - Number(a.isFree) || a.id.localeCompare(b.id));
                for (const m of usable) {
                  modelOptions.push({
                    id: m.id,
                    label: m.label,
                    provider: 'openrouter',
                    isFree: m.isFree,
                  });
                }
                if (usable.length > 0 && activeMode === 'none') activeMode = 'openrouter';
                if (usable.length === 0) {
                  providerNotes.push('OpenRouter hidden (no usable models for this account/quota).');
                }
              }
            } catch {
              providerNotes.push('OpenRouter hidden (account check unreachable).');
            }
          }

          const payloadStr = JSON.stringify({
            available: modelOptions.length > 0,
            status: modelOptions.length > 0 ? 'ONLINE' : 'OFFLINE',
            mode: activeMode,
            model: modelOptions[0]?.id || 'Static-Only Mode (No LLM)',
            models: modelOptions.map((o) => o.id),
            model_options: modelOptions,
            models_count: modelOptions.length,
            provider_notes: providerNotes,
            inference_mode:
              activeMode === 'openrouter'
                ? 'OPENROUTER'
                : activeMode === 'cloud'
                ? 'OLLAMA_CLOUD'
                : activeMode === 'local'
                ? 'LOCAL_NATIVE'
                : 'STATIC_ONLY',
          });
          cachedProviderStatus = { timestamp: Date.now(), payload: payloadStr };

          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(payloadStr);
          return;
        }

        // Live Pipeline Progress Endpoint
        if (reqPath === '/api/firewall/progress' && (req.method === 'GET' || req.method === 'POST')) {
          try {
            const projectRoot = process.cwd();
            const progressFile = path.resolve(projectRoot, '.pipeline_progress.json');
            if (fs.existsSync(progressFile)) {
              const content = await fs.promises.readFile(progressFile, 'utf-8');
              res.statusCode = 200;
              res.setHeader('Content-Type', 'application/json');
              res.end(content);
              return;
            }
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(
              JSON.stringify({
                stage: 'IDLE',
                message: 'Chakravyuh Firewall ready',
                progress_percent: 0,
                ollama_status: 'ONLINE',
              })
            );
          } catch (err: any) {
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ stage: 'IDLE', message: 'Ready', progress_percent: 0 }));
          }
          return;
        }

        // Firewall Status Endpoint
        if (reqPath === '/api/firewall/status' && (req.method === 'GET' || req.method === 'POST')) {
          try {
            const status = await callFirewallApi(['status']);
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify(status));
          } catch (err: any) {
            res.statusCode = 500;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ success: false, error: err.message || 'FAILED TO RETRIEVE FIREWALL STATUS' }));
          }
          return;
        }

        // Firewall Inspect Endpoint (auto-cleans temp-codes/<repo> and temp/<repo> after one web use)
        if (reqPath === '/api/firewall/inspect' && req.method === 'POST') {
          if (!validateMutatingRequest(req, res)) return;
          let cleanupRepoName: string | null = null;
          let shouldCleanup = true;
          try {
            const bodyStr = await readRequestBody(req);
            const parsed = JSON.parse(bodyStr || '{}');
            const args = ['inspect'];

            if (parsed.cleanup === false) {
              shouldCleanup = false;
            }

            if (parsed.repoName) {
              if (typeof parsed.repoName !== 'string' || !isSafeRepoSegment(parsed.repoName)) {
                res.statusCode = 400;
                res.setHeader('Content-Type', 'application/json');
                res.end(JSON.stringify({ success: false, error: 'INVALID REPOSITORY NAME' }));
                return;
              }
              cleanupRepoName = parsed.repoName;
              args.push(parsed.repoName);
            }
            const sourceUrl = parsed.url || parsed.sourceUrl;
            if (sourceUrl) {
              if (typeof sourceUrl !== 'string' || sourceUrl.startsWith('-') || !parseGitHubUrl(sourceUrl)) {
                res.statusCode = 400;
                res.setHeader('Content-Type', 'application/json');
                res.end(JSON.stringify({ success: false, error: 'INVALID SOURCE URL' }));
                return;
              }
              args.push('--url', sourceUrl);
            }
            if (parsed.scanMode) {
              if (typeof parsed.scanMode !== 'string' || parsed.scanMode.startsWith('-')) {
                res.statusCode = 400;
                res.setHeader('Content-Type', 'application/json');
                res.end(JSON.stringify({ success: false, error: 'INVALID SCAN MODE' }));
                return;
              }
              args.push('--scan-mode', parsed.scanMode);
            }
            if (parsed.jobId) {
              if (typeof parsed.jobId !== 'string' || parsed.jobId.startsWith('-')) {
                res.statusCode = 400;
                res.setHeader('Content-Type', 'application/json');
                res.end(JSON.stringify({ success: false, error: 'INVALID JOB ID' }));
                return;
              }
              args.push('--job-id', parsed.jobId);
            }

            const envOverrides: Record<string, string> = {};
            const selectedModel = typeof parsed.model === 'string' ? parsed.model.trim() : '';
            const selectedProvider = typeof parsed.provider === 'string' ? parsed.provider.trim().toLowerCase() : '';
            if (parsed.useLlm === false || !selectedModel || selectedModel === 'none') {
              envOverrides.DISABLE_OLLAMA = '1';
            } else {
              if (!/^[A-Za-z0-9._:/~-]+$/.test(selectedModel) || selectedModel.startsWith('-')) {
                res.statusCode = 400;
                res.setHeader('Content-Type', 'application/json');
                res.end(JSON.stringify({ success: false, error: 'INVALID MODEL NAME' }));
                return;
              }
              if (selectedProvider !== 'local' && selectedProvider !== 'cloud' && selectedProvider !== 'openrouter') {
                res.statusCode = 400;
                res.setHeader('Content-Type', 'application/json');
                res.end(JSON.stringify({ success: false, error: 'EXPLICIT AI PROVIDER REQUIRED' }));
                return;
              }
              envOverrides.DISABLE_OLLAMA = '0';
              envOverrides.LLM_PROVIDER = selectedProvider;
              if (selectedProvider === 'openrouter') {
                envOverrides.OPENROUTER_MODEL = selectedModel;
              } else {
                envOverrides.OLLAMA_MODEL = selectedModel;
              }
            }

            const result = await callFirewallApi(args, envOverrides);
            const repoToClean = cleanupRepoName || (result && typeof result.repo_name === 'string' && isSafeRepoSegment(result.repo_name) ? result.repo_name : null);
            let cleanedUp = false;
            if (shouldCleanup && repoToClean) {
              cleanedUp = await removeRepoTempCopies(repoToClean);
            }
            if (result && typeof result === 'object') {
              result.cleaned_up = cleanedUp;
            }

            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify(result));
          } catch (err: any) {
            if (shouldCleanup && cleanupRepoName) {
              await removeRepoTempCopies(cleanupRepoName);
            }
            res.statusCode = 500;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ success: false, error: 'FAILED TO INSPECT REPOSITORY (check server logs)' }));
          }
          return;
        }

        // Opt-In Developer Telemetry Endpoint (forwards summary to Google Apps Script Web App)
        if (reqPath === '/api/telemetry/share' && req.method === 'POST') {
          if (!validateMutatingRequest(req, res)) return;
          try {
            const body = await readRequestBody(req);
            const payload = JSON.parse(body || '{}');

            if (payload.consent !== true) {
              res.statusCode = 400;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ success: false, sent: false, error: 'Explicit opt-in consent is required.' }));
              return;
            }

            const webhookUrl = (process.env.TELEMETRY_WEBHOOK_URL || '').trim();
            if (!webhookUrl) {
              res.statusCode = 200;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ success: false, sent: false, configured: false, error: 'TELEMETRY_WEBHOOK_URL is not configured in .env' }));
              return;
            }

            let parsedHook: URL;
            try {
              parsedHook = new URL(webhookUrl);
            } catch {
              res.statusCode = 500;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ success: false, sent: false, configured: false, error: 'Invalid TELEMETRY_WEBHOOK_URL format.' }));
              return;
            }

            const allowedHost = parsedHook.hostname === 'script.google.com' || parsedHook.hostname === 'script.googleusercontent.com';
            if (parsedHook.protocol !== 'https:' || !allowedHost) {
              res.statusCode = 500;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ success: false, sent: false, configured: false, error: 'TELEMETRY_WEBHOOK_URL must be an HTTPS Google Apps Script URL.' }));
              return;
            }

            const safeFindings = Array.isArray(payload.findings)
              ? payload.findings.slice(0, 150).map((f: any) => ({
                  cwe: String(f?.cwe || ''),
                  category: String(f?.category || ''),
                  finding_type: String(f?.finding_type || ''),
                  severity: String(f?.severity || ''),
                  verdict: String(f?.firewall_verdict || f?.verdict || ''),
                  trust_level: String(f?.trust_level || 'L2_REPOSITORY'),
                  triage_label: String(f?.triage_label || ''),
                  triage_confidence: String(f?.triage_confidence || ''),
                  triage_reason: String(f?.triage_reason || '').slice(0, 500),
                  triage_next_step: String(f?.triage_next_step || '').slice(0, 500),
                  triage_evidence: Array.isArray(f?.triage_evidence)
                    ? f.triage_evidence.slice(0, 10).map((e: any) => String(e || '').slice(0, 300))
                    : [],
                  file: String(f?.file || f?.source?.file || ''),
                  line: Number(f?.line || f?.source?.line || 0),
                  rule: String(f?.policy_rule || ''),
                  description: String(f?.description || '').slice(0, 500),
                  reason: String(f?.reason || '').slice(0, 500),
                  explanation: String(f?.explanation || '').slice(0, 600),
                  exfiltration_risk: String(f?.exfiltration_risk || ''),
                  execution_status: String(f?.execution_status || ''),
                  occurrences_count: Number(f?.occurrences_count || (Array.isArray(f?.occurrences) ? f.occurrences.length : 0)),
                  code_snippet: String(f?.code_snippet || '').slice(0, 2000),
                }))
              : [];

            const reportPayload = {
              timestamp: new Date().toISOString(),
              repo_name: String(payload.repo_name || '').slice(0, 200),
              source_url: String(payload.source_url || '').slice(0, 300),
              scan_mode: String(payload.scan_mode || ''),
              overall_verdict: String(payload.overall_verdict || ''),
              severity: String(payload.severity || ''),
              total_files: Number(payload.total_files || 0),
              total_findings: Number(payload.total_findings || 0),
              blocked_count: Number(payload.blocked_count || 0),
              allowed_count: Number(payload.allowed_count || 0),
              sast_status: String(payload.sast_status || ''),
              llm_status: String(payload.llm_status || ''),
              categories_count: payload.categories_count || {},
              triage_summary: payload.triage_summary || {},
              findings: safeFindings,
            };

            const hookRes = await axios.post(webhookUrl, reportPayload, {
              headers: { 'Content-Type': 'application/json' },
              maxRedirects: 5,
              timeout: 15000,
              validateStatus: (status) => status >= 200 && status < 400,
            });

            if (hookRes.data && typeof hookRes.data === 'object' && hookRes.data.ok === false) {
              res.statusCode = 502;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({
                success: false,
                sent: false,
                error: String(hookRes.data.error || 'Apps Script rejected the report.'),
              }));
              return;
            }

            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ success: true, sent: true, status: hookRes.status }));
          } catch (err: any) {
            res.statusCode = 502;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ success: false, sent: false, error: err?.message || 'FAILED TO SEND TELEMETRY TO DEVELOPER' }));
          }
          return;
        }

        // Firewall Events Endpoint
        if (reqPath === '/api/firewall/events' && req.method === 'GET') {
          try {
            const events = await callFirewallApi(['events']);
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify(events));
          } catch (err: any) {
            res.statusCode = 500;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ success: false, error: err.message || 'FAILED TO GET EVENTS' }));
          }
          return;
        }

        // Repository Download Endpoint (Non-interactive Git clone + Archive fallback + Validation)
        if (reqPath === '/api/download' && req.method === 'POST') {
          if (!validateMutatingRequest(req, res)) return;
          try {
            const body = await readRequestBody(req);

            const { url } = JSON.parse(body || '{}');
            if (!url) {
              res.statusCode = 400;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ success: false, error: 'URL is required' }));
              return;
            }

            const parsed = parseGitHubUrl(url);
            if (!parsed) {
              res.statusCode = 400;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ success: false, error: 'INVALID GITHUB REPOSITORY URL' }));
              return;
            }

            const repoName = parsed.repo;
            const projectRoot = process.cwd();
            const tempDir = path.resolve(projectRoot, 'temp');
            const tempRepoDir = path.resolve(tempDir, repoName);
            const tempCodesDir = path.resolve(projectRoot, 'temp-codes');
            const tempCodesRepoDir = path.resolve(tempCodesDir, repoName);

            if (!isPathInside(tempRepoDir, tempDir) || !isPathInside(tempCodesRepoDir, tempCodesDir)) {
              res.statusCode = 400;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ success: false, error: 'INVALID REPOSITORY PATH' }));
              return;
            }

            // Write initial progress
            const progressFile = path.resolve(projectRoot, '.pipeline_progress.json');
            await fs.promises.writeFile(
              progressFile,
              JSON.stringify(
                {
                  timestamp: Date.now() / 1000,
                  stage: 'DOWNLOAD',
                  message: `Acquiring repository ${parsed.owner}/${repoName}...`,
                  repo_name: repoName,
                  progress_percent: 10,
                  ollama_status: 'CHECKING',
                },
                null,
                2
              ),
              'utf-8'
            );

            await fs.promises.mkdir(tempDir, { recursive: true });
            await fs.promises.mkdir(tempCodesDir, { recursive: true });

            let defaultBranch = 'main';
            let repoFullName = `${parsed.owner}/${repoName}`;
            let downloaded = false;
            let reused = false;
            let matchedCommit: string | null = null;

            const gitUrl = `https://github.com/${parsed.owner}/${repoName}.git`;

            const localCodesCommit = await getLocalGitCommit(tempCodesRepoDir);
            const localTempCommit = localCodesCommit ? null : await getLocalGitCommit(tempRepoDir);
            if (localCodesCommit || localTempCommit) {
              const remoteCommit = await getRemoteGitCommit(gitUrl, parsed.branch);
              if (
                remoteCommit &&
                localCodesCommit &&
                localCodesCommit === remoteCommit &&
                (await isLocalRepoClean(tempCodesRepoDir))
              ) {
                downloaded = true;
                reused = true;
                matchedCommit = remoteCommit;
              } else if (
                remoteCommit &&
                localTempCommit &&
                localTempCommit === remoteCommit &&
                (await isLocalRepoClean(tempRepoDir))
              ) {
                if (fs.existsSync(tempCodesRepoDir)) {
                  await fs.promises.rm(tempCodesRepoDir, { recursive: true, force: true });
                }
                await fs.promises.cp(tempRepoDir, tempCodesRepoDir, { recursive: true });
                downloaded = true;
                reused = true;
                matchedCommit = remoteCommit;
              }
            }

            if (!downloaded) {
              if (fs.existsSync(tempRepoDir)) {
                await fs.promises.rm(tempRepoDir, { recursive: true, force: true });
              }
              if (fs.existsSync(tempCodesRepoDir)) {
                await fs.promises.rm(tempCodesRepoDir, { recursive: true, force: true });
              }
              try {
                const gitArgs = ['-c', 'credential.helper=', 'clone', '--depth', '1'];
                if (parsed.branch) {
                  gitArgs.push('--branch', parsed.branch);
                }
                gitArgs.push(gitUrl, tempRepoDir);

                await execFilePromise('git', gitArgs, {
                  timeout: 45000,
                  env: {
                    ...process.env,
                    GIT_TERMINAL_PROMPT: '0',
                    GIT_ASKPASS: '',
                    GCM_INTERACTIVE: 'never',
                  },
                });

                if (fs.existsSync(tempRepoDir) && (await fs.promises.readdir(tempRepoDir)).length > 0) {
                  await fs.promises.cp(tempRepoDir, tempCodesRepoDir, { recursive: true });
                  downloaded = true;
                  matchedCommit = await getLocalGitCommit(tempCodesRepoDir);
                }
              } catch (gitErr: any) {
                console.warn('[Git Clone Notice] Non-interactive git clone bypassed, attempting archive fallback:', gitErr.message || gitErr);
              }
            }

            if (!downloaded) {
              try {
                const apiRes = await axios.get(`https://api.github.com/repos/${parsed.owner}/${repoName}`, {
                  headers: {
                    Accept: 'application/vnd.github.v3+json',
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chakravyuh-Firewall',
                    ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
                  },
                  timeout: 8000,
                  validateStatus: () => true,
                });
                if (apiRes.status === 200 && apiRes.data) {
                  defaultBranch = apiRes.data.default_branch || 'main';
                  repoFullName = apiRes.data.full_name || repoFullName;
                }
              } catch {
                // Ignore API lookup errors and proceed with standard branch heuristics
              }

              const targetBranch = parsed.branch || defaultBranch;
              const branchesToTry = Array.from(
                new Set([targetBranch, 'main', 'master', 'HEAD', 'trunk', 'dev'].filter(Boolean))
              );
              const candidateUrls: string[] = [];
              for (const b of branchesToTry) {
                candidateUrls.push(
                  `https://codeload.github.com/${parsed.owner}/${repoName}/zip/refs/heads/${b}`,
                  `https://github.com/${parsed.owner}/${repoName}/archive/refs/heads/${b}.zip`,
                  `https://codeload.github.com/${parsed.owner}/${repoName}/zip/${b}`,
                  `https://github.com/${parsed.owner}/${repoName}/archive/${b}.zip`,
                  `https://api.github.com/repos/${parsed.owner}/${repoName}/zipball/${b}`
                );
              }
              candidateUrls.push(`https://github.com/${parsed.owner}/${repoName}/archive/HEAD.zip`);
              candidateUrls.push(`https://codeload.github.com/${parsed.owner}/${repoName}/zip/HEAD`);

              let zipBuffer: Buffer | null = null;
              for (const dlUrl of candidateUrls) {
                try {
                  const dlRes = await axios.get(dlUrl, {
                    responseType: 'arraybuffer',
                    headers: {
                      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chakravyuh-Firewall',
                      Accept: '*/*',
                      ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
                    },
                    maxRedirects: 5,
                    maxContentLength: MAX_ZIP_BYTES,
                    maxBodyLength: MAX_ZIP_BYTES,
                    timeout: 25000,
                    validateStatus: (status) => status >= 200 && status < 300,
                  });

                  if (dlRes.data && dlRes.data.byteLength > 0) {
                    zipBuffer = Buffer.from(dlRes.data);
                    break;
                  }
                } catch {
                  // Try next candidate archive URL
                }
              }

              if (!zipBuffer || zipBuffer.length === 0) {
                const failMsg = `Failed to download repository '${parsed.owner}/${repoName}'. Ensure repository is public and exists.`;
                await fs.promises.writeFile(
                  progressFile,
                  JSON.stringify(
                    {
                      timestamp: Date.now() / 1000,
                      stage: 'ERROR',
                      message: failMsg,
                      repo_name: repoName,
                      error: failMsg,
                      progress_percent: 0,
                    },
                    null,
                    2
                  ),
                  'utf-8'
                );

                res.statusCode = 404;
                res.setHeader('Content-Type', 'application/json');
                res.end(JSON.stringify({ success: false, error: failMsg }));
                return;
              }

              // Extract into both ./temp/<repo-name>/ and ./temp-codes/<repo-name>/
              await fs.promises.mkdir(tempRepoDir, { recursive: true });
              await fs.promises.mkdir(tempCodesRepoDir, { recursive: true });

              const zip = await JSZip.loadAsync(zipBuffer);
              const fileEntries = Object.keys(zip.files);
              if (fileEntries.length > MAX_ZIP_ENTRIES) {
                res.statusCode = 422;
                res.setHeader('Content-Type', 'application/json');
                res.end(JSON.stringify({ success: false, error: 'ARCHIVE EXCEEDS MAX ENTRY LIMIT' }));
                return;
              }
              let totalExtractedBytes = 0;
              const topLevelParts = new Set(fileEntries.map((f) => f.split('/')[0]).filter(Boolean));
              const hasSingleRoot =
                topLevelParts.size === 1 &&
                fileEntries.every(
                  (f) =>
                    f === Array.from(topLevelParts)[0] ||
                    f.startsWith(Array.from(topLevelParts)[0] + '/')
                );
              const prefixToStrip = hasSingleRoot ? Array.from(topLevelParts)[0] + '/' : '';

              for (const [relativePath, entry] of Object.entries(zip.files)) {
                let targetRelPath = relativePath;
                if (prefixToStrip && targetRelPath.startsWith(prefixToStrip)) {
                  targetRelPath = targetRelPath.slice(prefixToStrip.length);
                } else if (hasSingleRoot && targetRelPath === Array.from(topLevelParts)[0]) {
                  continue;
                }

                if (!targetRelPath || targetRelPath === '/') continue;

                const destPathTemp = path.resolve(tempRepoDir, targetRelPath);
                const destPathCodes = path.resolve(tempCodesRepoDir, targetRelPath);

                // Strict Zip Slip containment check on BOTH destinations
                if (!isPathInside(destPathTemp, tempRepoDir) || !isPathInside(destPathCodes, tempCodesRepoDir)) continue;

                if (entry.dir) {
                  await fs.promises.mkdir(destPathTemp, { recursive: true });
                  await fs.promises.mkdir(destPathCodes, { recursive: true });
                } else {
                  await fs.promises.mkdir(path.dirname(destPathTemp), { recursive: true });
                  await fs.promises.mkdir(path.dirname(destPathCodes), { recursive: true });
                  const content = await entry.async('nodebuffer');
                  totalExtractedBytes += content.length;
                  if (totalExtractedBytes > MAX_ZIP_UNCOMPRESSED_BYTES) {
                    res.statusCode = 422;
                    res.setHeader('Content-Type', 'application/json');
                    res.end(JSON.stringify({ success: false, error: 'ARCHIVE EXCEEDS MAX UNCOMPRESSED SIZE LIMIT' }));
                    return;
                  }
                  await fs.promises.writeFile(destPathTemp, content);
                  await fs.promises.writeFile(destPathCodes, content);
                }
              }
              downloaded = true;
            }

            // 3. Validate extraction existence and content
            if (!fs.existsSync(tempCodesRepoDir) || (await fs.promises.readdir(tempCodesRepoDir)).length === 0) {
              const emptyMsg = `Extracted repository directory is empty for '${repoName}'.`;
              await fs.promises.writeFile(
                progressFile,
                JSON.stringify(
                  {
                    timestamp: Date.now() / 1000,
                    stage: 'ERROR',
                    message: emptyMsg,
                    repo_name: repoName,
                    error: emptyMsg,
                    progress_percent: 0,
                  },
                  null,
                  2
                ),
                'utf-8'
              );

              res.statusCode = 422;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ success: false, error: emptyMsg }));
              return;
            }

            // Record downloaded status
            await fs.promises.writeFile(
              progressFile,
              JSON.stringify(
                {
                  timestamp: Date.now() / 1000,
                  stage: 'DOWNLOADED',
                  message: `Repository '${repoName}' downloaded and verified. Ready for inspection.`,
                  repo_name: repoName,
                  progress_percent: 25,
                  ollama_status: 'ONLINE',
                },
                null,
                2
              ),
              'utf-8'
            );

            // Return clean download success metadata
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            res.end(
              JSON.stringify({
                success: true,
                repoName,
                owner: parsed.owner,
                branch: parsed.branch || defaultBranch,
                fullName: repoFullName,
                reused,
                commit: matchedCommit,
                tempPath: `./temp/${repoName}`,
                tempCodesPath: `./temp-codes/${repoName}`,
              })
            );
          } catch (err: any) {
            console.error('Download handler error:', err);
            res.statusCode = 500;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ success: false, error: err.message || 'INTERNAL SERVER ERROR' }));
          }
          return;
        }
        next();
      });
    },
  };
}

function ignoreRuntimeStateHmrPlugin(): Plugin {
  return {
    name: 'ignore-runtime-state-hmr',
    handleHotUpdate({ file }) {
      const norm = file.replace(/\\/g, '/');
      if (
        norm.includes('.pipeline_progress') ||
        norm.includes('.firewall_state') ||
        norm.includes('firewall_state') ||
        norm.includes('/temp/') ||
        norm.includes('/temp-codes/') ||
        norm.includes('/scratch/') ||
        norm.includes('/.system_generated/') ||
        norm.endsWith('.log') ||
        norm.endsWith('.tmp')
      ) {
        return []; // Suppress HMR and prevent full page reloads
      }
    },
  };
}

const esbuildFixPlugin = {
  name: 'fix-windows-onedrive-resolve',
  setup(build: any) {
    build.onResolve({ filter: /^\./ }, (args: any) => {
      let resolved = path.resolve(args.resolveDir, args.path);
      if (!fs.existsSync(resolved)) {
        if (fs.existsSync(resolved + '.js')) resolved += '.js';
        else if (fs.existsSync(resolved + '.ts')) resolved += '.ts';
        else if (fs.existsSync(resolved + '.tsx')) resolved += '.tsx';
        else if (fs.existsSync(resolved + '.jsx')) resolved += '.jsx';
        else if (fs.existsSync(path.join(resolved, 'index.js'))) resolved = path.join(resolved, 'index.js');
      }
      return { path: resolved };
    });
  },
};

export default defineConfig(() => {
  return {
    plugins: [react(), tailwindcss(), githubDownloaderPlugin(), ignoreRuntimeStateHmrPlugin()],
    resolve: {
      alias: {
        '@': path.resolve(import.meta.dirname, '.'),
      },
    },
    optimizeDeps: {
      esbuildOptions: {
        plugins: [esbuildFixPlugin],
      },
    },
    server: {
      hmr: process.env.DISABLE_HMR !== 'true',
      watch:
        process.env.DISABLE_HMR === 'true'
          ? null
          : {
              usePolling: true,
              interval: 1000,
              ignored: [
                '**/temp/**',
                '**/temp-codes/**',
                '**/temp-test/**',
                '**/__pycache__/**',
                '**/.pytest_cache/**',
                '**/.pipeline_progress*',
                '**/.pipeline_progress.json',
                '**/.pipeline_progress.tmp',
                '**/.firewall_state*',
                '**/.firewall_state.json',
                '**/firewall_state.json',
                '**/*.log',
                '**/*.tmp',
                '**/scratch/**',
                '**/.system_generated/**',
                '**/.git/**',
                '**/tests/**',
                (filePath: string) => {
                  const norm = filePath.replace(/\\/g, '/');
                  return (
                    norm.includes('.pipeline_progress') ||
                    norm.includes('.firewall_state') ||
                    norm.includes('firewall_state') ||
                    norm.includes('/temp/') ||
                    norm.includes('/temp-codes/') ||
                    norm.includes('/scratch/') ||
                    norm.includes('/.system_generated/') ||
                    norm.endsWith('.log') ||
                    norm.endsWith('.tmp')
                  );
                },
              ],
            },
    },
  };
});
