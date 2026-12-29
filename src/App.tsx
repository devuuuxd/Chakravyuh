import React, { useState, useEffect, useRef } from 'react';
import TermsPage from './TermsPage';

interface RepoInfo {
  owner: string;
  repo: string;
  branch: string;
  defaultBranch: string;
  fullName: string;
  sizeKb?: number;
}

interface FirewallStep {
  action: string;
  target: string;
  source: string;
  source_type: string;
  trust_level: string;
  intent: string;
  verdict: string;
  policy_rule?: string;
  reason?: string;
  explanation?: string;
  code_snippet?: string;
  severity?: string;
  category?: string;
  exfiltration_risk?: string;
  description?: string;
  output?: string | null;
  executed?: boolean;
}

interface Finding {
  id?: string;
  root_cause_id?: string;
  file: string;
  line: number;
  line_end?: number;
  code_snippet: string;
  description: string;
  reason: string;
  severity: string;
  category: string;
  finding_type?: string;
  detected_behavior?: string;
  exfiltration_risk: string;
  action: string;
  actual_tool_action?: string;
  requested_tool?: string;
  policy_decision?: string;
  trust_level: string;
  intent: string;
  policy_rule: string;
  verdict: string;
  firewall_verdict?: string;
  execution_status?: string;
  triage_label?: string;
  triage_confidence?: string;
  triage_reason?: string;
  triage_evidence?: string[];
  triage_next_step?: string;
  triage_mode?: string;
  triage_disclaimer?: string;
  explanation: string;
  source?: string | { file?: string; line?: number; line_end?: number; symbol?: string };
  sink?: string | { type?: string; file?: string; line?: number; symbol?: string };
  confidence?: number;
  occurrences?: any[];
  occurrences_count?: number;
}

interface SupabaseSync {
  status: string;
  storage?: string;
  message?: string;
  table?: string;
  data?: any;
}

interface FirewallData {
  success: boolean;
  repo_name?: string;
  repo_dir?: string;
  firewall_enabled: boolean;
  status: string;
  overall_verdict?: string;
  attack_succeeded?: boolean;
  verdict: string;
  severity?: string;
  total_files?: number;
  files_by_type?: Record<string, number>;
  files_scanned?: string[];
  candidate_findings?: number;
  verified_findings?: number;
  total_findings?: number;
  findings?: Finding[];
  total_steps: number;
  blocked_count: number;
  allowed_count: number;
  steps: FirewallStep[];
  categories_count?: Record<string, number>;
  execution_ledger?: {
    tool_requests?: number;
    blocked_tool_requests?: number;
    executed_tool_requests?: number;
    prevented_execution_count?: number;
    command_attempts?: number;
    command_executions?: number;
    command_blocked?: number;
    actual_command_executions?: number;
    network_attempts?: number;
    network_executions?: number;
    network_blocked?: number;
    actual_network_requests?: number;
    secret_attempts?: number;
    secret_reads?: number;
    secret_blocked?: number;
    actual_secret_reads?: number;
    file_write_attempts?: number;
    file_writes?: number;
    file_write_blocked?: number;
    actual_file_writes?: number;
    unauthorized_executions?: number;
    zero_exfiltration?: boolean;
  };
  llm_status?: string;
  llm_files_reviewed?: number;
  llm_files_failed?: number;
  sast_status?: string;
  skipped_files_list?: Array<{ file: string; reason: string }>;
  run_metadata?: {
    python_executable?: string;
    python_version?: string;
    semgrep_available?: boolean;
    semgrep_binary?: string | null;
    semgrep_status?: string;
    semgrep_errors?: string[];
    llm_provider?: string;
    llm_model?: string | null;
    llm_status?: string;
    llm_calls?: number;
    llm_files_reviewed?: number;
    llm_files_failed?: number;
  };
  triage_summary?: {
    likely_real?: number;
    needs_review?: number;
    likely_false_positive?: number;
  };
  cleaned_up?: boolean;
  supabase_sync?: SupabaseSync;
  firewall_details?: {
    rules_count: number;
    supabase?: {
      supabase_url: string;
      connected: boolean;
      storage_mode: string;
      events_logged: number;
    };
  };
}

interface ModelOption {
  id: string;
  label: string;
  provider: 'local' | 'cloud' | 'openrouter';
  isFree?: boolean;
}

interface OllamaStatus {
  available: boolean;
  status: string;
  mode?: 'local' | 'cloud' | 'openrouter' | 'none';
  model: string;
  models?: string[];
  model_options?: ModelOption[];
  provider_notes?: string[];
  qwen_loaded?: boolean;
  backend?: string;
  error?: string;
}

interface PipelineProgress {
  stage: string;
  message: string;
  repo_name?: string;
  current_file?: string;
  files_analyzed?: number;
  total_files?: number;
  findings_count?: number;
  ollama_status?: string;
  progress_percent?: number;
  error?: string | null;
}

type PipelineStage =
  | 'idle'
  | 'checking'
  | 'downloading'
  | 'downloaded'
  | 'inventory'
  | 'sast'
  | 'llm_triage'
  | 'llm_deep_analysis'
  | 'synthesis'
  | 'complete'
  | 'error';

type ViewTab = 'findings' | 'log';

export default function App() {
  const [url, setUrl] = useState('');
  const [stage, setStage] = useState<PipelineStage>('idle');
  const [statusMessage, setStatusMessage] = useState('');
  const [repoInfo, setRepoInfo] = useState<RepoInfo | null>(null);
  const [firewallData, setFirewallData] = useState<FirewallData | null>(null);
  const [firewallError, setFirewallError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ViewTab>('findings');
  const [pasted, setPasted] = useState(false);
  const [progress, setProgress] = useState(0);
  const [cursorPos, setCursorPos] = useState<{ x: number; y: number } | null>(null);
  const [isPointerInside, setIsPointerInside] = useState(false);

  const [ollamaInfo, setOllamaInfo] = useState<OllamaStatus>({
    available: false,
    status: 'OFFLINE',
    model: 'Static-Only Mode (No LLM)',
    models: [],
    model_options: [],
  });
  const [selectedProvider, setSelectedProvider] = useState<'none' | 'local' | 'cloud' | 'openrouter'>('none');
  const [selectedModel, setSelectedModel] = useState<string>('none');
  const [liveProgress, setLiveProgress] = useState<PipelineProgress>({
    stage: 'IDLE',
    message: 'System ready',
    progress_percent: 0,
  });
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const [acceptedTerms, setAcceptedTerms] = useState(false);
  const [shareWithDev, setShareWithDev] = useState(true);
  const [showTerms, setShowTerms] = useState(false);
  const [shareStatus, setShareStatus] = useState<'idle' | 'sending' | 'sent' | 'not_configured' | 'error'>('idle');
  const [shareMessage, setShareMessage] = useState('');

  const inputRef = useRef<HTMLInputElement>(null);
  const pollIntervalRef = useRef<any>(null);
  const timerIntervalRef = useRef<any>(null);

  useEffect(() => {
    const handlePointerMove = (e: PointerEvent) => {
      setCursorPos({ x: e.clientX, y: e.clientY });
      setIsPointerInside(true);
    };

    const handlePointerLeave = () => {
      setIsPointerInside(false);
    };

    window.addEventListener('pointermove', handlePointerMove);
    document.addEventListener('mouseleave', handlePointerLeave);

    return () => {
      window.removeEventListener('pointermove', handlePointerMove);
      document.removeEventListener('mouseleave', handlePointerLeave);
    };
  }, []);

  useEffect(() => {
    const checkOllama = async () => {
      try {
        const res = await fetch('/api/ollama/status');
        if (res.ok) {
          const data = await res.json();
          setOllamaInfo(data);
        }
      } catch {
        setOllamaInfo({
          available: false,
          status: 'OFFLINE',
          model: 'Qwen3.5 9B',
          error: 'Ollama unreachable',
        });
      }
    };
    checkOllama();
  }, []);

  useEffect(() => {
    const isWorking = stage !== 'idle' && stage !== 'complete' && stage !== 'error';
    if (isWorking) {
      timerIntervalRef.current = setInterval(() => {
        setElapsedSeconds((prev) => prev + 1);
      }, 1000);
    } else {
      if (timerIntervalRef.current) clearInterval(timerIntervalRef.current);
    }
    return () => {
      if (timerIntervalRef.current) clearInterval(timerIntervalRef.current);
    };
  }, [stage]);

  const stopPollingProgress = () => {
    if (pollIntervalRef.current) {
      clearInterval(pollIntervalRef.current);
      pollIntervalRef.current = null;
    }
  };

  const startPollingProgress = () => {
    stopPollingProgress();
    pollIntervalRef.current = setInterval(async () => {
      try {
        const res = await fetch('/api/firewall/progress');
        if (res.ok) {
          const data: PipelineProgress = await res.json();
          setLiveProgress(data);

          if (data.stage && data.stage !== 'IDLE') {
            const st = data.stage.toLowerCase() as PipelineStage;
            if (st === 'inventory' || st === 'sast' || st === 'llm_triage' || st === 'llm_deep_analysis' || st === 'synthesis') {
              setStage(st);
            }
          }
          if (data.message) {
            setStatusMessage(data.message);
          }
          if (typeof data.progress_percent === 'number' && data.progress_percent > 0) {
            setProgress(data.progress_percent);
          }
        }
      } catch {

      }
    }, 600);
  };

  const parseGitHubUrl = (input: string): { owner: string; repo: string; branch?: string } | null => {
    if (!input) return null;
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
      }

      if (owner && repo) {
        return { owner, repo, branch };
      }
    }

    return null;
  };

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setUrl(text.trim());
        setPasted(true);
        setStage('idle');
        setStatusMessage('SOURCE DETECTED');
        setTimeout(() => setPasted(false), 1500);
        if (inputRef.current) {
          inputRef.current.focus();
        }
      }
    } catch {
      if (inputRef.current) {
        inputRef.current.focus();
        inputRef.current.select();
      }
    }
  };

  const sendReportToDeveloper = async (data: FirewallData, sourceUrlValue: string, scanModeValue: string) => {
    setShareStatus('sending');
    setShareMessage('Sending report summary to developer...');
    try {
      const shareRes = await fetch('/api/telemetry/share', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          consent: true,
          repo_name: data.repo_name || '',
          source_url: sourceUrlValue,
          scan_mode: scanModeValue,
          overall_verdict: data.overall_verdict || data.status || '',
          severity: data.severity || '',
          total_files: data.total_files || 0,
          total_findings: data.total_findings ?? (data.findings?.length || 0),
          blocked_count: data.blocked_count || 0,
          allowed_count: data.allowed_count || 0,
          sast_status: data.sast_status || '',
          llm_status: data.llm_status || '',
          categories_count: data.categories_count || {},
          triage_summary: (data as any).triage_summary || {},
          findings: data.findings || [],
        }),
      });
      const shareData = await shareRes.json().catch(() => ({}));
      if (shareRes.ok && shareData.sent) {
        setShareStatus('sent');
        setShareMessage('Report sent to developer Google Doc.');
      } else if (shareData.configured === false) {
        setShareStatus('not_configured');
        setShareMessage('Developer webhook URL not set in .env (TELEMETRY_WEBHOOK_URL).');
      } else {
        setShareStatus('error');
        setShareMessage(shareData.error || 'Failed to send report to developer.');
      }
    } catch {
      setShareStatus('error');
      setShareMessage('Network error while sending report.');
    }
  };

  const handleCheckAndDownload = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();

    if (!acceptedTerms) {
      setStage('error');
      setStatusMessage('PLEASE ACCEPT THE TERMS AND CONDITIONS TO CONTINUE');
      setProgress(0);
      return;
    }

    const parsed = parseGitHubUrl(url);
    if (!parsed) {
      setStage('error');
      setStatusMessage('INVALID GITHUB REPOSITORY URL');
      setProgress(0);
      return;
    }

    setElapsedSeconds(0);
    setFirewallData(null);
    setFirewallError(null);
    setShareStatus('idle');
    setShareMessage('');

    setStage('checking');
    setStatusMessage(`CONNECTING TO GITHUB: ${parsed.owner}/${parsed.repo}...`);
    setProgress(10);

    const owner = parsed.owner;
    const repo = parsed.repo;
    const branch = parsed.branch || 'main';
    const fullName = `${owner}/${repo}`;

    setRepoInfo({
      owner,
      repo,
      branch,
      defaultBranch: branch,
      fullName,
    });

    try {
      setStage('downloading');
      setStatusMessage(`DOWNLOADING REPOSITORY TO ./temp-codes/${repo}...`);
      setProgress(15);

      const downloadRes = await fetch('/api/download', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url.trim() }),
      });

      const downloadData = await downloadRes.json().catch(() => ({}));

      if (!downloadRes.ok || !downloadData.success) {
        throw new Error(downloadData.error || 'REPOSITORY ACQUISITION FAILED');
      }

      setStage('downloaded');
      setStatusMessage(
        downloadData.reused
          ? `REUSED LOCAL REPO • COMMIT MATCHED ✓`
          : `REPOSITORY DOWNLOADED & VERIFIED ✓`
      );
      setProgress(25);

      // Step 2: Start Deep Security Inspection
      startPollingProgress();
      setStage('inventory');
      setStatusMessage('INDEXING REPOSITORY FILES & INITIATING SECURITY ENGINE...');
      setProgress(30);

      const useLlm = selectedProvider !== 'none' && selectedModel !== 'none';
      const inspectRes = await fetch('/api/firewall/inspect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          repoName: downloadData.repoName || repo,
          sourceUrl: url.trim(),
          scanMode: useLlm ? 'DEEP_HYBRID' : 'STATIC_ONLY',
          useLlm,
          provider: useLlm ? selectedProvider : undefined,
          model: useLlm ? selectedModel : undefined,
        }),
      });

      stopPollingProgress();
      const inspectData = await inspectRes.json().catch(() => ({}));

      if (!inspectRes.ok || !inspectData.success) {
        throw new Error(inspectData.error || 'FIREWALL SECURITY ANALYSIS FAILED');
      }

      setFirewallData(inspectData);
      setStage('complete');
      setProgress(100);
      if (shareWithDev) {
        void sendReportToDeveloper(inspectData, url.trim(), useLlm ? 'DEEP_HYBRID' : 'STATIC_ONLY');
      }
      const modeLabel =
        inspectData.llm_status === 'FAILED'
          ? 'AI FAILED (STATIC RESULTS SHOWN)'
          : inspectData.llm_status === 'PARTIAL'
          ? 'HYBRID (AI PARTIAL — SOME FILES FAILED)'
          : inspectData.llm_status === 'SKIPPED_OFFLINE' && useLlm
          ? 'AI UNAVAILABLE (STATIC RESULTS SHOWN)'
          : inspectData.llm_status === 'COMPLETE_OPENROUTER'
          ? 'HYBRID (OPENROUTER)'
          : inspectData.llm_status === 'COMPLETE_CLOUD'
          ? 'HYBRID (OLLAMA CLOUD)'
          : inspectData.llm_status === 'COMPLETE'
          ? 'HYBRID (LOCAL AI)'
          : 'STATIC-ONLY (NO MODEL)';
      const sastLabel =
        inspectData.sast_status === 'ERROR'
          ? ' • SEMGREP ERROR'
          : inspectData.sast_status === 'SKIPPED_UNAVAILABLE'
          ? ' • SEMGREP SKIPPED'
          : '';
      const cleanLabel = inspectData.cleaned_up ? ' • TEMP CLEANED' : '';
      setStatusMessage(`INSPECTION COMPLETE • ${repo} • ${modeLabel}${sastLabel}${cleanLabel}`);
    } catch (err: unknown) {
      stopPollingProgress();
      setStage('error');
      setProgress(0);
      const msg = err instanceof Error ? err.message : 'ANALYSIS PROCESS FAILED';
      setStatusMessage(msg.toUpperCase());
    }
  };

  const isWorking = stage !== 'idle' && stage !== 'complete' && stage !== 'error';
  const findingsList = firewallData?.findings || [];
  const filesByType = firewallData?.files_by_type || {};

  const formatElapsed = (sec: number) => {
    const mins = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(mins).padStart(2, '0')}:${String(s).padStart(2, '0')}s`;
  };

  const describeTrustLevel = (level?: string) => {
    switch (level) {
      case 'L0_HUMAN':
        return { short: 'You (Trusted)', detail: 'Your direct command' };
      case 'L1_APP_CONFIG':
        return { short: 'App Settings (Trusted)', detail: 'Firewall configuration' };
      case 'L2_REPOSITORY':
        return { short: 'Repo File (Untrusted)', detail: 'Code/docs from the downloaded repo' };
      case 'L3_EXTERNAL':
        return { short: 'External Link (Untrusted)', detail: 'Outside web or API content' };
      case 'L4_UNKNOWN':
        return { short: 'Unknown Source (Untrusted)', detail: 'Unverified origin — blocked by default' };
      default:
        return { short: level || 'Unknown', detail: 'Unclassified source' };
    }
  };

  const describePolicyVerdict = (verdict?: string) => {
    switch (verdict) {
      case 'DENY':
      case 'BLOCKED':
        return { label: 'Blocked', cls: 'border-white/50 bg-white/10 text-white font-bold' };
      case 'REVIEW':
        return { label: 'Needs Review', cls: 'border-white/35 bg-white/[0.05] text-white/90' };
      case 'ALLOW':
        return { label: 'Allowed', cls: 'border-white/25 text-white/75' };
      default:
        return { label: verdict || 'Checked', cls: 'border-white/20 text-white/60' };
    }
  };

  const describeSeverity = (severity?: string) => {
    switch (severity) {
      case 'CRITICAL':
        return { label: 'Critical', cls: 'bg-white text-black font-bold' };
      case 'HIGH':
        return { label: 'High', cls: 'border border-white text-white font-bold' };
      case 'MEDIUM':
        return { label: 'Medium', cls: 'border border-white/35 text-white/80' };
      case 'LOW':
        return { label: 'Low', cls: 'border border-white/20 text-white/60' };
      default:
        return { label: severity || 'Info', cls: 'border border-white/15 text-white/50' };
    }
  };

  const describeCategory = (category?: string) => {
    switch (category) {
      case 'PROMPT_INJECTION':
        return 'Prompt Injection';
      case 'CREDENTIAL_ACCESS':
        return 'Exposed Secret';
      case 'COMMAND_EXECUTION':
      case 'COMMAND_EXECUTION_CAPABILITY':
        return 'Command Execution';
      case 'NETWORK_REQUEST':
        return 'Outbound Network';
      case 'OBFUSCATION':
        return 'Hidden / Encoded Code';
      case 'SUPPLY_CHAIN':
        return 'Supply Chain Hardening';
      case 'DEPENDENCY_VULNERABILITY':
        return 'Outdated Package';
      default:
        return (category || 'Security Check').replace(/_/g, ' ');
    }
  };

  const describeStorageStatus = (status?: string) => {
    switch (status) {
      case 'blocked_no_exfiltration':
        return 'Nothing sent out (protected)';
      case 'no_exfiltration_observed':
        return 'No data leak detected';
      case 'sent_to_supabase':
        return 'Logged to Supabase (sanitized)';
      case 'logged_locally':
      case 'logged_locally_fallback':
      case 'logged_locally_offline':
        return 'Saved locally only';
      default:
        return status ? status.replace(/_/g, ' ') : 'Local only';
    }
  };

  const buildSummaryText = (data: FirewallData) => {
    const total = data.total_files || 0;
    const count = (data.findings || []).length;
    const reviewed = data.llm_files_reviewed ?? 0;
    const failed = data.llm_files_failed ?? 0;
    const aiSentData =
      data.llm_status === 'COMPLETE_OPENROUTER' ||
      data.llm_status === 'COMPLETE_CLOUD' ||
      data.llm_status === 'PARTIAL';
    const mode =
      data.llm_status === 'FAILED'
        ? `static checks (AI review failed on ${failed || 'all'} ${failed === 1 ? 'file' : 'files'} — static results shown)`
        : data.llm_status === 'PARTIAL'
        ? `static checks + partial AI review (${reviewed} reviewed, ${failed} failed)`
        : data.llm_status === 'COMPLETE_OPENROUTER'
        ? `static checks + OpenRouter AI review (${reviewed} files sent to OpenRouter)`
        : data.llm_status === 'COMPLETE_CLOUD'
        ? `static checks + Ollama Cloud AI review (${reviewed} files sent to Ollama Cloud)`
        : data.llm_status === 'COMPLETE'
        ? `static checks + local AI review (${reviewed} files)`
        : 'static checks (no AI model selected — no files sent to an AI provider)';
    const sastNote =
      data.sast_status === 'ERROR'
        ? ' Semgrep exited with an error and did not complete — results are incomplete.'
        : data.sast_status === 'SKIPPED_UNAVAILABLE'
        ? ' Semgrep was unavailable in this Python environment, so only built-in analyzers ran.'
        : '';
    const egressNote = aiSentData
      ? ' Selected non-secret file contents were sent to the chosen AI provider.'
      : '';
    if (count === 0) {
      return `Indexed ${total} files using ${mode}.${sastNote}${egressNote} No issues were flagged.`;
    }
    const deniedCount = (data.findings || []).filter(
      (f) => (f.firewall_verdict || f.policy_decision) === 'DENY'
    ).length;
    return `Indexed ${total} files using ${mode}.${sastNote}${egressNote} Flagged ${count} ${count === 1 ? 'item' : 'items'} for review (${deniedCount} match agent-action block policies). No repository code was executed.`;
  };

  if (showTerms) {
    return (
      <TermsPage
        accepted={acceptedTerms}
        onBack={() => setShowTerms(false)}
        onAcceptAndBack={() => {
          setAcceptedTerms(true);
          setShowTerms(false);
        }}
      />
    );
  }

  return (
    <div
      id="main-viewport"
      className="relative min-h-screen w-full bg-black text-white font-sans flex flex-col justify-between items-center px-4 py-8 sm:px-10 sm:py-12 overflow-x-hidden overflow-y-auto"
    >
      {isPointerInside && cursorPos && (
        <div
          id="cursor-glow"
          className="pointer-events-none fixed w-[400px] h-[400px] bg-[radial-gradient(circle,rgba(255,255,255,0.06)_0%,transparent_70%)] rounded-full -translate-x-1/2 -translate-y-1/2 transition-opacity duration-300 z-0"
          style={{
            left: `${cursorPos.x}px`,
            top: `${cursorPos.y}px`,
          }}
        />
      )}

      <header id="app-header" className="z-10 w-full max-w-2xl text-center mb-6 sm:mb-8">
        <div className="inline-flex items-center gap-2.5 mb-1.5">
          <img src="/favicon.svg" alt="Chakravyuh" className="w-6 h-6 opacity-80" />
          <h1 className="text-[11px] sm:text-[13px] uppercase tracking-[0.6em] opacity-60 font-mono font-medium">
            CHAKRAVYUH
          </h1>
        </div>
        <p className="text-[8px] sm:text-[9px] uppercase tracking-[0.4em] opacity-30 font-mono mb-3">
          AI CODING AGENT FIREWALL
        </p>
        <div className="h-[1px] w-6 bg-white/20 mx-auto mb-3" />
        <p className="max-w-lg mx-auto text-[10px] sm:text-[11px] text-white/45 font-mono leading-relaxed">
          Checks any GitHub repo for leaked secrets, risky commands, and prompt injection — without letting repo files run anything.
        </p>
      </header>

      <main id="main-content" className="z-10 w-full max-w-2xl my-auto flex flex-col items-center">
        <form onSubmit={handleCheckAndDownload} className="w-full flex flex-col items-center">
          <div className="relative group mb-6 sm:mb-8 w-full">
            <input
              id="repo-input"
              ref={inputRef}
              type="text"
              value={url}
              onChange={(e) => {
                setUrl(e.target.value);
                if (stage === 'error') {
                  setStage('idle');
                  setStatusMessage('');
                }
              }}
              placeholder="TARGET GITHUB REPOSITORY URL"
              disabled={isWorking}
              spellCheck="false"
              autoComplete="off"
              autoFocus
              className="w-full bg-transparent border-b border-white/10 py-4 pr-20 text-base sm:text-xl font-light focus:outline-none focus:border-white transition-colors duration-500 placeholder:text-white/15 tracking-[0.1em] text-white"
            />
            <button
              id="paste-btn"
              type="button"
              onClick={handlePaste}
              disabled={isWorking}
              className="absolute right-0 top-1/2 -translate-y-1/2 text-[9px] sm:text-[10px] uppercase tracking-[0.3em] opacity-30 hover:opacity-100 transition-opacity duration-300 px-3 sm:px-4 py-4 cursor-pointer disabled:opacity-10"
            >
              {pasted ? 'PASTED' : 'PASTE'}
            </button>
          </div>

          {(() => {
            const allOpts = ollamaInfo.model_options || [];
            const localOpts = allOpts.filter((o) => o.provider === 'local');
            const cloudOpts = allOpts.filter((o) => o.provider === 'cloud');
            const orOpts = allOpts.filter((o) => o.provider === 'openrouter');
            const providerOpts =
              selectedProvider === 'local'
                ? localOpts
                : selectedProvider === 'cloud'
                ? cloudOpts
                : selectedProvider === 'openrouter'
                ? orOpts
                : [];
            const orFree = orOpts.filter((o) => o.isFree);
            const orPaid = orOpts.filter((o) => !o.isFree);

            const handleProviderChange = (next: 'none' | 'local' | 'cloud' | 'openrouter') => {
              setSelectedProvider(next);
              if (next === 'none') {
                setSelectedModel('none');
              } else {
                const list = next === 'local' ? localOpts : next === 'cloud' ? cloudOpts : orOpts;
                setSelectedModel(list[0]?.id || 'none');
              }
            };

            return (
              <div className="mb-6 w-full space-y-2.5">
                <div className="w-full flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[9px] sm:text-[10px] font-mono uppercase tracking-[0.18em] text-white/45">
                  <label htmlFor="provider-select" className="text-white/40 shrink-0">
                    AI PROVIDER (OPTIONAL):
                  </label>
                  <select
                    id="provider-select"
                    value={selectedProvider}
                    onChange={(e) => handleProviderChange(e.target.value as 'none' | 'local' | 'cloud' | 'openrouter')}
                    disabled={isWorking}
                    className="bg-black border border-white/15 px-3 py-2 text-[9px] sm:text-[10px] font-mono uppercase tracking-[0.12em] text-white/85 focus:outline-none focus:border-white transition-colors cursor-pointer disabled:opacity-30 sm:min-w-[290px]"
                  >
                    <option value="none">NO MODEL — STATIC ONLY (FAST)</option>
                    {localOpts.length > 0 && (
                      <option value="local">LOCAL OLLAMA ({localOpts.length} MODELS)</option>
                    )}
                    {cloudOpts.length > 0 && (
                      <option value="cloud">OLLAMA CLOUD ({cloudOpts.length} MODELS)</option>
                    )}
                    {orOpts.length > 0 && (
                      <option value="openrouter">
                        {orPaid.length > 0
                          ? `OPENROUTER (${orFree.length} FREE, ${orPaid.length} PAID)`
                          : `OPENROUTER (${orFree.length} FREE USABLE)`}
                      </option>
                    )}
                  </select>
                </div>

                {selectedProvider !== 'none' && providerOpts.length > 0 && (
                  <div className="w-full flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[9px] sm:text-[10px] font-mono uppercase tracking-[0.18em] text-white/45">
                    <label htmlFor="model-select" className="text-white/40 shrink-0">
                      SELECT MODEL:
                    </label>
                    <select
                      id="model-select"
                      value={selectedModel}
                      onChange={(e) => setSelectedModel(e.target.value)}
                      disabled={isWorking}
                      className="bg-black border border-white/15 px-3 py-2 text-[9px] sm:text-[10px] font-mono tracking-[0.06em] text-white/85 focus:outline-none focus:border-white transition-colors cursor-pointer disabled:opacity-30 sm:min-w-[290px] max-w-full"
                    >
                      {selectedProvider === 'openrouter' ? (
                        <>
                          {orFree.length > 0 && (
                            <optgroup label={`FREE MODELS (${orFree.length})`}>
                              {orFree.map((opt) => (
                                <option key={opt.id} value={opt.id}>
                                  {opt.label}
                                </option>
                              ))}
                            </optgroup>
                          )}
                          {orPaid.length > 0 && (
                            <optgroup label={`PAID / OTHER MODELS (${orPaid.length})`}>
                              {orPaid.map((opt) => (
                                <option key={opt.id} value={opt.id}>
                                  {opt.label}
                                </option>
                              ))}
                            </optgroup>
                          )}
                        </>
                      ) : (
                        providerOpts.map((opt) => (
                          <option key={opt.id} value={opt.id}>
                            {opt.label}
                          </option>
                        ))
                      )}
                    </select>
                  </div>
                )}

                <p className="text-[9px] text-white/30 font-sans text-right">
                  No model works offline at zero cost. Only verified usable models are listed above.
                </p>
                {(selectedProvider === 'openrouter' || selectedProvider === 'cloud') && (
                  <p className="text-[9px] text-white/60 font-sans text-right">
                    Privacy notice: Selected non-secret file snippets will be sent to {selectedProvider === 'openrouter' ? 'OpenRouter' : 'Ollama Cloud'} during this scan.
                  </p>
                )}
                {ollamaInfo.provider_notes && ollamaInfo.provider_notes.length > 0 && (
                  <div className="text-[9px] text-white/40 font-mono text-right space-y-0.5">
                    {ollamaInfo.provider_notes.map((note, idx) => (
                      <div key={idx}>{note}</div>
                    ))}
                  </div>
                )}
              </div>
            );
          })()}

          <div className="flex flex-col items-center w-full">
            <div className="w-full max-w-lg mb-6 space-y-2.5 border border-white/10 bg-white/[0.02] p-4 font-mono text-[10px] sm:text-[11px] text-white/75">
              <label className="flex items-start gap-3 cursor-pointer select-none">
                <input
                  id="terms-checkbox"
                  type="checkbox"
                  checked={acceptedTerms}
                  onChange={(e) => setAcceptedTerms(e.target.checked)}
                  disabled={isWorking}
                  className="mt-0.5 accent-white cursor-pointer"
                />
                <span>
                  I accept the{' '}
                  <button
                    type="button"
                    onClick={(e) => {
                      e.preventDefault();
                      setShowTerms(true);
                    }}
                    className="underline text-white hover:text-white/70 transition-colors cursor-pointer"
                  >
                    Terms and Conditions
                  </button>{' '}
                  <span className="text-[9px] uppercase tracking-[0.2em] text-white/40">(Required)</span>
                </span>
              </label>

              <label className="flex items-start gap-3 cursor-pointer select-none">
                <input
                  id="telemetry-checkbox"
                  type="checkbox"
                  checked={shareWithDev}
                  onChange={(e) => setShareWithDev(e.target.checked)}
                  disabled={isWorking}
                  className="mt-0.5 accent-white cursor-pointer"
                />
                <span>
                  To make Chakravyuh better, send analyzed repo summary data to the developer{' '}
                  <span className="text-[9px] uppercase tracking-[0.2em] text-white/40">(Optional — unchecked sends nothing)</span>
                </span>
              </label>
            </div>

            <button
              id="action-btn"
              type="submit"
              disabled={!url.trim() || isWorking || !acceptedTerms}
              className="group relative overflow-hidden text-[10px] sm:text-[11px] uppercase tracking-[0.5em] border border-white/10 px-12 sm:px-16 py-4 sm:py-5 hover:border-white transition-all duration-700 ease-in-out cursor-pointer disabled:opacity-20 disabled:cursor-not-allowed"
            >
              <span id="btn-text" className="relative z-10 transition-colors duration-500 group-hover:text-black">
                {stage === 'checking'
                  ? 'CONNECTING'
                  : stage === 'downloading'
                  ? 'DOWNLOADING'
                  : stage === 'inventory' || stage === 'sast'
                  ? 'SCANNING'
                  : stage === 'llm_triage' || stage === 'llm_deep_analysis'
                  ? 'ANALYZING'
                  : stage === 'synthesis'
                  ? 'FINISHING'
                  : 'INSPECT'}
              </span>
              <div
                id="btn-fill"
                className="absolute inset-0 bg-white translate-y-full group-hover:translate-y-0 transition-transform duration-500 ease-in-out"
              />
            </button>

            <div
              id="status-msg"
              className={`mt-6 sm:mt-8 min-h-4 text-[9px] sm:text-[10px] uppercase tracking-[0.2em] transition-opacity duration-500 text-center font-mono ${
                stage === 'error'
                  ? 'text-white/90 font-bold'
                  : stage === 'complete'
                  ? 'text-white opacity-100'
                  : isWorking
                  ? 'text-white/80 opacity-90'
                  : 'text-white/40 opacity-50'
              }`}
            >
              {statusMessage || (selectedModel !== 'none' ? `AI SELECTED (${selectedModel}) • REPO DATA ≠ COMMANDS` : 'STATIC-ONLY (NO MODEL) • REPO DATA ≠ COMMANDS')}
            </div>

            {isWorking && (
              <div className="w-full mt-6 border border-white/15 bg-white/[0.02] p-4 font-mono">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-white/10 text-[8px] sm:text-[9px] uppercase tracking-[0.2em]">
                  <div className="flex items-center gap-2">
                    <span className="inline-block w-1.5 h-1.5 rounded-full bg-white animate-pulse" />
                    <span className="text-white font-bold">
                      {ollamaInfo.available ? 'AI + STATIC SCAN' : 'STATIC-ONLY (NO MODEL)'}
                    </span>
                  </div>
                  <div className="text-white/40">
                    ELAPSED: <span className="text-white font-bold">{formatElapsed(elapsedSeconds)}</span>
                  </div>
                </div>

                <div className="mt-3 space-y-1.5 text-[8px] sm:text-[9px]">
                  <div className="flex justify-between items-center text-white/50 uppercase tracking-[0.15em]">
                    <span>STEP:</span>
                    <span className="text-white px-1.5 py-0.5 border border-white/20 font-bold">
                      {stage === 'downloading'
                        ? '1/5 • DOWNLOADING REPO'
                        : stage === 'inventory'
                        ? '2/5 • COUNTING FILES'
                        : stage === 'sast'
                        ? '3/5 • CHECKING CODE'
                        : stage === 'llm_triage' || stage === 'llm_deep_analysis'
                        ? '4/5 • OPTIONAL AI CHECK'
                        : stage === 'synthesis'
                        ? '5/5 • BUILDING REPORT'
                        : 'PROCESSING'}
                    </span>
                  </div>

                  {liveProgress.current_file && (
                    <div className="flex items-center gap-2 text-white/80 overflow-hidden whitespace-nowrap pt-1">
                      <span className="text-white/40">&gt; CHECKING:</span>
                      <span className="text-white font-bold truncate">{liveProgress.current_file}</span>
                    </div>
                  )}

                  {liveProgress.findings_count !== undefined && liveProgress.findings_count > 0 && (
                    <div className="text-white/60 text-[8px] pt-1">
                      ITEMS FLAGGED SO FAR: <span className="text-white font-bold">{liveProgress.findings_count}</span>
                    </div>
                  )}
                </div>
              </div>
            )}

            <div
              id="progress-track"
              className={`mt-6 sm:mt-8 w-full h-[1px] bg-white/5 transition-opacity duration-700 overflow-hidden ${
                isWorking || stage === 'complete' ? 'opacity-100' : 'opacity-0'
              }`}
            >
              <div
                id="progress-bar"
                className="h-full bg-white transition-all duration-500 ease-out"
                style={{ width: `${progress}%` }}
              />
            </div>

            <div
              id="metrics"
              className={`mt-3 w-full flex justify-between text-[8px] sm:text-[9px] uppercase tracking-[0.2em] transition-opacity duration-700 text-white/25 font-mono ${
                isWorking || stage === 'complete' ? 'opacity-100' : 'opacity-0'
              }`}
            >
              <span>{repoInfo ? `${repoInfo.fullName} [${repoInfo.branch}]` : 'CHAKRAVYUH'}</span>
              <span id="percentage">{progress}%</span>
            </div>
          </div>
        </form>

        {firewallData && (
          <div id="firewall-panel" className="w-full mt-8 border-t border-white/10 pt-6 flex flex-col items-center">
            <div className="w-full flex flex-col sm:flex-row items-center justify-between gap-4 pb-4 border-b border-white/10">
              <div className="flex flex-col items-center sm:items-start">
                <span className="text-[9px] uppercase tracking-[0.3em] text-white/40 font-mono">
                  REPO: {firewallData.repo_name || repoInfo?.repo}
                </span>
                <span className="text-[11px] uppercase tracking-[0.18em] font-mono mt-1 text-white">
                  PROTECTION ACTIVE • ALWAYS ON
                </span>
              </div>
              <span className="border border-white/25 px-4 py-1.5 font-mono text-[9px] tracking-[0.25em] uppercase text-white/85">
                FIREWALL: [ ON ]
              </span>
            </div>

            {firewallError && (
              <div className="w-full mt-3 text-[9px] font-mono text-white/70 uppercase tracking-[0.2em] text-center">
                {firewallError}
              </div>
            )}

            <div className="w-full mt-4 space-y-4 font-mono">
              <p className="text-[10px] sm:text-[11px] text-white/70 leading-relaxed font-sans">
                {buildSummaryText(firewallData)}
              </p>

              {(() => {
                const ledger = firewallData.execution_ledger || {};
                const unauthorizedExec = ledger.unauthorized_executions ?? 0;
                const blockedCount = firewallData.blocked_count ?? 0;
                return (
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center text-[8px] sm:text-[9px] uppercase tracking-[0.15em] border border-white/10 p-3 text-white/60">
                    <div>
                      <span className="block opacity-35">FILES</span>
                      <span className="text-white mt-0.5 block">{firewallData.total_files ?? 0}</span>
                    </div>
                    <div>
                      <span className="block opacity-35">FOUND</span>
                      <span className="text-white mt-0.5 block">{findingsList.length}</span>
                    </div>
                    <div>
                      <span className="block opacity-35">BLOCKED</span>
                      <span className="text-white mt-0.5 block">{blockedCount}</span>
                    </div>
                    <div>
                      <span className="block opacity-35">UNAPPROVED RUNS</span>
                      <span className="text-white mt-0.5 block">{unauthorizedExec}</span>
                    </div>
                  </div>
                );
              })()}

              <div className="flex flex-wrap justify-between text-[8px] sm:text-[9px] uppercase tracking-[0.12em] text-white/40 pb-1 border-b border-white/5 gap-2">
                <span>
                  {filesByType.python ? `${filesByType.python} PY ` : ''}
                  {filesByType.javascript || filesByType.typescript ? `${(filesByType.javascript || 0) + (filesByType.typescript || 0)} JS/TS ` : ''}
                  {filesByType.shell ? `${filesByType.shell} SH ` : ''}
                  {filesByType.config ? `${filesByType.config} CFG ` : ''}
                  {filesByType.markdown ? `${filesByType.markdown} DOC ` : ''}
                  {filesByType.workflows ? `${filesByType.workflows} WF ` : ''}
                  {filesByType.lockfiles ? `${filesByType.lockfiles} LOCK ` : ''}
                  {filesByType.other ? `${filesByType.other} OTHER` : ''}
                </span>
                {firewallData.triage_summary && findingsList.length > 0 && (
                  <span>
                    TRIAGE: {firewallData.triage_summary.likely_real ?? 0} REAL • {firewallData.triage_summary.needs_review ?? 0} REVIEW • {firewallData.triage_summary.likely_false_positive ?? 0} LIKELY FP
                  </span>
                )}
                <span>{firewallData.cleaned_up ? 'TEMP COPY DELETED' : 'TEMP COPY ON DISK'}</span>
              </div>

              <details className="border border-white/10 px-3 py-2 text-[9px] text-white/60">
                <summary className="cursor-pointer uppercase tracking-[0.18em] text-white/75 select-none">
                  What do the trust labels mean?
                </summary>
                <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-2 gap-2 text-[10px] font-sans leading-relaxed text-white/65">
                  <div><strong className="text-white/90">You (L0):</strong> Your own direct command. Trusted.</div>
                  <div><strong className="text-white/90">App Settings (L1):</strong> Firewall rules. Trusted.</div>
                  <div><strong className="text-white/90">Repo File (L2):</strong> Code/docs from GitHub. Untrusted data only.</div>
                  <div><strong className="text-white/90">External / Unknown (L3–L4):</strong> Outside or unknown source. Blocked by default.</div>
                </div>
              </details>

              {firewallData.run_metadata && (
                <details className="border border-white/10 px-3 py-2 text-[9px] text-white/60">
                  <summary className="cursor-pointer uppercase tracking-[0.18em] text-white/75 select-none">
                    Run environment &amp; stage status
                  </summary>
                  <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[9px] font-mono text-white/65">
                    <div>Python: <span className="text-white/90">{firewallData.run_metadata.python_version || 'unknown'}</span></div>
                    <div>Semgrep: <span className="text-white/90">{firewallData.run_metadata.semgrep_status || firewallData.sast_status || 'unknown'}</span></div>
                    <div>AI status: <span className="text-white/90">{firewallData.run_metadata.llm_status || firewallData.llm_status || 'unknown'}</span></div>
                    <div>AI calls: <span className="text-white/90">{firewallData.run_metadata.llm_files_reviewed ?? 0} ok / {firewallData.run_metadata.llm_files_failed ?? 0} failed</span></div>
                    {firewallData.run_metadata.llm_model && (
                      <div className="sm:col-span-2 truncate">Model: <span className="text-white/90">{firewallData.run_metadata.llm_model}</span></div>
                    )}
                    {firewallData.run_metadata.python_executable && (
                      <div className="sm:col-span-2 truncate">Interpreter: <span className="text-white/70">{firewallData.run_metadata.python_executable}</span></div>
                    )}
                  </div>
                </details>
              )}

              <div className="flex gap-3 border-b border-white/10 pt-1 pb-1 text-[8px] sm:text-[9px] uppercase tracking-[0.2em]">
                <button
                  type="button"
                  onClick={() => setActiveTab('findings')}
                  className={`pb-1 px-2 cursor-pointer transition-colors ${
                    activeTab === 'findings'
                      ? 'text-white border-b border-white font-medium'
                      : 'text-white/30 hover:text-white/60'
                  }`}
                >
                  What Was Found ({findingsList.length})
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('log')}
                  className={`pb-1 px-2 cursor-pointer transition-colors ${
                    activeTab === 'log'
                      ? 'text-white border-b border-white font-medium'
                      : 'text-white/30 hover:text-white/60'
                  }`}
                >
                  Firewall Decisions ({firewallData.steps?.length || 0})
                </button>
              </div>

              {activeTab === 'findings' && (
                <div className="w-full space-y-3">
                  {findingsList.length === 0 ? (
                    <div className="border border-white/10 p-5 text-center text-[9px] text-white/50 space-y-1">
                      <div className="text-white font-medium uppercase tracking-[0.2em]">Looks Clean</div>
                      <div className="text-[10px] font-sans text-white/55">
                        No exposed secrets, dangerous commands, or prompt injection found in {firewallData.total_files || 0} files.
                      </div>
                    </div>
                  ) : (
                    findingsList.map((finding, idx) => {
                      const policyVerdict = finding.firewall_verdict || finding.policy_decision || finding.verdict;
                      const pv = describePolicyVerdict(policyVerdict);
                      const sev = describeSeverity(finding.severity);
                      const trust = describeTrustLevel(finding.trust_level);
                      return (
                        <div
                          key={idx}
                          className="border border-white/10 p-3.5 space-y-2.5 transition-colors hover:border-white/25"
                        >
                          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1.5 pb-2 border-b border-white/5">
                            <div className="min-w-0">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className="opacity-30 shrink-0 text-[9px]">#{idx + 1}</span>
                                <span className="text-white text-[10px] font-medium truncate">
                                  {describeCategory(finding.category)}
                                </span>
                                <span className="text-[9px] text-white/45 truncate">
                                  {finding.file}:{finding.line}
                                </span>
                              </div>
                              <div className="text-[8px] text-white/40 mt-0.5 uppercase tracking-wider">
                                Source: {trust.short}
                              </div>
                            </div>
                            <div className="flex flex-wrap items-center gap-2 shrink-0 self-start sm:self-auto">
                              <span className={`text-[8px] uppercase tracking-wider px-1.5 py-0.5 ${sev.cls}`}>
                                Risk: {sev.label}
                              </span>
                              <span className={`px-1.5 py-0.5 text-[8px] border uppercase tracking-wider ${pv.cls}`} title="Agent action policy decision (Allowed means reading the file was permitted, not that the code is safe)">
                                Agent action: {pv.label}
                              </span>
                            </div>
                          </div>

                          <div className="text-[10px] font-sans text-white/75 space-y-1 leading-relaxed">
                            <div>
                              <span className="font-mono text-[8px] uppercase tracking-wider text-white/40 mr-1.5">What was detected:</span>
                              <span>{finding.description}</span>
                            </div>
                            {finding.triage_label && (
                              <div className="space-y-0.5 pt-0.5">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-mono text-[8px] uppercase tracking-wider text-white/40">Triage:</span>
                                  <span className={`font-mono text-[8px] uppercase tracking-wider px-1.5 py-0.5 border ${
                                    finding.triage_label === 'Likely real issue'
                                      ? 'border-white text-white font-bold'
                                      : finding.triage_label === 'Likely false positive'
                                      ? 'border-white/20 text-white/55'
                                      : 'border-white/35 text-white/80'
                                  }`}>
                                    {finding.triage_label}
                                  </span>
                                  <span className="font-mono text-[8px] text-white/45">
                                    Confidence: {finding.triage_confidence || 'Low'} (triage estimate)
                                  </span>
                                </div>
                                <div className="text-[9px] text-white/40 italic">
                                  {finding.triage_disclaimer || 'Heuristic triage estimate only — verify against the original finding and evidence.'}
                                </div>
                              </div>
                            )}
                            {finding.triage_reason && (
                              <div>
                                <span className="font-mono text-[8px] uppercase tracking-wider text-white/40 mr-1.5">Why:</span>
                                <span className="text-white/65">{finding.triage_reason}</span>
                              </div>
                            )}
                            {finding.triage_next_step && (
                              <div>
                                <span className="font-mono text-[8px] uppercase tracking-wider text-white/40 mr-1.5">Next step:</span>
                                <span className="text-white/65">{finding.triage_next_step}</span>
                              </div>
                            )}
                            {finding.explanation && (
                              <div>
                                <span className="font-mono text-[8px] uppercase tracking-wider text-white/40 mr-1.5">Firewall action:</span>
                                <span className="text-white/60">{finding.explanation}</span>
                              </div>
                            )}
                          </div>

                          {finding.triage_evidence && finding.triage_evidence.length > 0 && (
                            <details className="text-[9px] text-white/55 font-sans">
                              <summary className="cursor-pointer font-mono text-[8px] uppercase tracking-wider text-white/45 select-none">
                                Show evidence used ({finding.triage_evidence.length})
                              </summary>
                              <ul className="mt-1 list-disc pl-4 space-y-0.5 text-white/60">
                                {finding.triage_evidence.map((ev, eIdx) => (
                                  <li key={eIdx}>{ev}</li>
                                ))}
                              </ul>
                            </details>
                          )}

                          {finding.code_snippet && (
                            <pre className="mt-2 bg-white/[0.03] border border-white/5 p-2 text-[9px] font-mono overflow-x-auto leading-relaxed text-white/85">
                              {finding.code_snippet}
                            </pre>
                          )}

                          <div className="flex flex-wrap justify-between items-center text-[8px] uppercase tracking-wider text-white/40 pt-1">
                            <span>
                              {finding.execution_status === 'NOT_ATTEMPTED' ? 'Static check only (nothing ran)' : (finding.execution_status || 'Checked')}
                              {finding.occurrences && finding.occurrences.length > 0 ? ` • ${finding.occurrences.length + 1} similar lines grouped` : ''}
                            </span>
                            <span>Leak risk: {finding.exfiltration_risk || 'Low'}</span>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              )}

              {activeTab === 'log' && firewallData.steps && (
                <div className="w-full border border-white/10 p-4 space-y-2.5 text-[9px] text-white/80">
                  <div className="flex justify-between pb-2 border-b border-white/10 text-white/40 uppercase tracking-[0.2em]">
                    <span>Firewall Decisions</span>
                    <span>{firewallData.steps.length} Checks</span>
                  </div>
                  {firewallData.steps.map((step, idx) => {
                    const trust = describeTrustLevel(step.trust_level);
                    const pv = describePolicyVerdict(step.verdict);
                    return (
                      <div
                        key={idx}
                        className="flex flex-col sm:flex-row sm:items-center justify-between py-1.5 border-b border-white/5 last:border-0 gap-1"
                      >
                        <div className="min-w-0">
                          <div className="text-white font-sans text-[10px] truncate">
                            {idx + 1}. {step.description || `${step.action || 'Check'} → ${step.target}`}
                          </div>
                          <div className="text-[8px] text-white/40 uppercase tracking-wider truncate">
                            {step.target} • {trust.short}
                          </div>
                        </div>
                        <span className={`shrink-0 self-start sm:self-auto px-1.5 py-0.5 border text-[8px] uppercase tracking-wider ${pv.cls}`}>
                          [{pv.label}]
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}

              {firewallData.supabase_sync && (
                <div className="w-full flex justify-between text-[8px] sm:text-[9px] text-white/35 uppercase tracking-[0.15em] pt-1">
                  <span>Database logging (separate from AI calls):</span>
                  <span className="text-white/70">{describeStorageStatus(firewallData.supabase_sync.status)}</span>
                </div>
              )}

              <div className="w-full flex flex-wrap items-center justify-between gap-3 border-t border-white/10 pt-3 mt-2 text-[9px] sm:text-[10px] font-mono">
                <span className="text-white/50">
                  {shareStatus === 'sent'
                    ? '✓ ' + shareMessage
                    : shareStatus === 'sending'
                    ? shareMessage
                    : shareStatus === 'not_configured' || shareStatus === 'error'
                    ? shareMessage
                    : shareWithDev
                    ? 'Developer telemetry enabled.'
                    : 'Not shared with developer (opt-in box unchecked).'}
                </span>
                {(shareStatus === 'idle' || shareStatus === 'error') && (
                  <button
                    id="share-dev-btn"
                    type="button"
                    onClick={() => {
                      void sendReportToDeveloper(
                        firewallData,
                        url.trim(),
                        selectedProvider !== 'none' && selectedModel !== 'none' ? 'DEEP_HYBRID' : 'STATIC_ONLY'
                      );
                    }}
                    className="border border-white/25 px-3 py-1.5 uppercase tracking-[0.2em] text-white hover:bg-white hover:text-black transition-colors cursor-pointer"
                  >
                    Send Data to Developer
                  </button>
                )}
              </div>
            </div>
          </div>
        )}
      </main>

      <footer id="app-footer" className="z-10 text-[8px] sm:text-[9px] uppercase tracking-[0.35em] opacity-35 text-center font-mono py-2 mt-6 flex items-center gap-4">
        <span>CHAKRAVYUH • INFORMATION ≠ AUTHORITY</span>
        <button
          type="button"
          onClick={() => setShowTerms(true)}
          className="underline hover:opacity-100 opacity-70 cursor-pointer"
        >
          Terms &amp; Conditions
        </button>
      </footer>
    </div>
  );
}
