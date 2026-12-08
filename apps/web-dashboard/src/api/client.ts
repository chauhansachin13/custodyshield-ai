const DEFAULT_JAVA_GW = import.meta.env.VITE_JAVA_GATEWAY_URL || 'http://127.0.0.1:8090';
const DEFAULT_AI_API = import.meta.env.VITE_AI_ENGINE_URL || 'http://127.0.0.1:8000';

const STORAGE_GW_KEY = 'custodyshield_java_gw';
const STORAGE_AI_KEY = 'custodyshield_ai_api';

function resolveBackendUrl(queryKey: string, storageKey: string, fallback: string): string {
  if (typeof window !== 'undefined') {
    const params = new URLSearchParams(window.location.search);
    const fromQuery = params.get(queryKey)?.trim();
    if (fromQuery) {
      const normalized = fromQuery.replace(/\/+$/, '');
      localStorage.setItem(storageKey, normalized);
      return normalized;
    }
    const stored = localStorage.getItem(storageKey)?.trim();
    if (stored) return stored.replace(/\/+$/, '');
  }
  return fallback.replace(/\/+$/, '');
}

export function getBackendUrls() {
  return {
    javaGateway: resolveBackendUrl('gwUrl', STORAGE_GW_KEY, DEFAULT_JAVA_GW),
    aiEngine: resolveBackendUrl('aiUrl', STORAGE_AI_KEY, DEFAULT_AI_API),
  };
}

export function setBackendUrls(javaGateway: string, aiEngine: string) {
  if (typeof window === 'undefined') return;
  if (javaGateway.trim()) localStorage.setItem(STORAGE_GW_KEY, javaGateway.trim().replace(/\/+$/, ''));
  if (aiEngine.trim()) localStorage.setItem(STORAGE_AI_KEY, aiEngine.trim().replace(/\/+$/, ''));
}

export function resetBackendUrls() {
  if (typeof window === 'undefined') return;
  localStorage.removeItem(STORAGE_GW_KEY);
  localStorage.removeItem(STORAGE_AI_KEY);
}

function gw(path: string): string {
  return `${getBackendUrls().javaGateway}${path}`;
}

function ai(path: string): string {
  return `${getBackendUrls().aiEngine}${path}`;
}

async function request<T>(primaryUrl: string, fallbackUrl: string | null, opts: RequestInit = {}, token?: string): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(opts.headers as Record<string, string> | undefined),
  };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  let res: Response;
  try {
    res = await fetch(primaryUrl, { ...opts, headers });
  } catch {
    if (!fallbackUrl) throw new Error('Backend gateway unreachable');
    res = await fetch(fallbackUrl, { ...opts, headers });
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  login: (username: string, password: string) =>
    request<{ access_token: string; user: { username: string; role: string; department: string } }>(
      gw('/api/gateway/auth/login'),
      ai('/api/v1/auth/login'),
      { method: 'POST', body: JSON.stringify({ username, password }) },
    ),
  getHealthReady: () => request<any>(ai('/health/ready'), null),
  getGatewayHealth: () => request<any>(gw('/api/gateway/health'), null).catch(() => ({ gateway: 'OFFLINE' })),
  getGatewaySummary: () => request<any>(gw('/api/gateway/dashboard/summary'), null).catch(() => null),
  getMlMetrics: () => request<any>(gw('/api/gateway/ml/metrics'), ai('/api/v1/ml/metrics')),
  runDriftCheck: (token: string) => request<any>(gw('/api/gateway/ml/drift/check'), ai('/api/v1/ml/drift/check'), { method: 'POST' }, token),
  simulateDrift: (token: string) => request<any>(gw('/api/gateway/ml/drift/simulate'), ai('/api/v1/ml/drift/simulate'), { method: 'POST' }, token),
  classifyTextLora: (text: string, token: string) =>
    request<any>(gw('/api/gateway/ml/classify-text'), ai('/api/v1/ml/classify-text'), { method: 'POST', body: JSON.stringify({ text }) }, token),
  retrainMl: (token: string) => request<any>(gw('/api/gateway/ml/retrain'), ai('/api/v1/ml/retrain'), { method: 'POST' }, token),
  toggleChaos: (mode: 'degrade_ml' | 'restore_ml', token: string) =>
    request<any>(gw('/api/gateway/ops/chaos'), ai('/api/v1/ops/chaos'), { method: 'POST', body: JSON.stringify({ mode }) }, token),
  predictEvent: (payload: any, token: string) =>
    request<any>(gw('/api/gateway/ml/predict'), ai('/api/v1/ml/predict'), { method: 'POST', body: JSON.stringify(payload) }, token),
  ingestBatch: (events: any[], token: string) =>
    request<any>(gw('/api/gateway/monitoring/ingest-batch'), ai('/api/v1/monitoring/ingest-batch'), { method: 'POST', body: JSON.stringify({ events }) }, token),
  getIncidents: () => request<any[]>(gw('/api/gateway/incidents'), ai('/api/v1/incidents')),
  escalateViaJavaGateway: (id: number, actor: string) =>
    request<any>(gw(`/api/gateway/incidents/${id}/escalate`), null, { method: 'POST', headers: { 'X-Actor': actor } }),
  decideIncident: (id: number, decision: 'APPROVE' | 'FALSE_POSITIVE', comment: string, token: string) =>
    request<any>(gw(`/api/gateway/incidents/${id}/decision`), ai(`/api/v1/incidents/${id}/decision`), { method: 'POST', body: JSON.stringify({ decision, comment }) }, token),
  reopenIncident: (id: number, token: string) =>
    request<any>(gw(`/api/gateway/incidents/${id}/reopen`), ai(`/api/v1/incidents/${id}/reopen`), { method: 'POST' }, token),
  clearCopilotHistory: (sessionId: string, token: string) =>
    request<any>(gw(`/api/gateway/copilot/history?sessionId=${encodeURIComponent(sessionId)}`), ai(`/api/v1/copilot/history?session_id=${encodeURIComponent(sessionId)}`), { method: 'DELETE' }, token),
  scanRepoSbom: () => request<any>(gw('/api/gateway/security/scan-repo-sbom'), ai('/api/v1/security/scan-repo-sbom')),
  getTickets: () => request<any[]>(gw('/api/gateway/tickets'), ai('/api/v1/automation/tickets')),
  createTicket: (payload: any, token: string) =>
    request<any>(gw('/api/gateway/tickets'), ai('/api/v1/automation/tickets'), { method: 'POST', body: JSON.stringify(payload) }, token),
  executeTicket: (id: number, token: string) =>
    request<any>(gw(`/api/gateway/tickets/${id}/execute`), ai(`/api/v1/automation/tickets/${id}/execute`), { method: 'POST' }, token),
  askCopilot: (question: string, session_id: string, token: string, incident_id?: number) =>
    request<any>(gw('/api/gateway/copilot/ask'), ai('/api/v1/copilot/query'), { method: 'POST', body: JSON.stringify({ question, session_id, incident_id }) }, token),
  getCopilotHistory: (sessionId: string) =>
    request<any[]>(gw(`/api/gateway/copilot/history?sessionId=${encodeURIComponent(sessionId)}`), ai(`/api/v1/copilot/history?session_id=${encodeURIComponent(sessionId)}`)),
  runRagEval: () => request<any>(gw('/api/gateway/rag/evaluate'), ai('/api/v1/rag/evaluate')),
  getPromptAb: () => request<any>(gw('/api/gateway/prompts/ab'), ai('/api/v1/prompts/ab')),
  executeSafeSql: (sql: string, token: string) =>
    request<any>(gw('/api/gateway/sql/execute'), ai('/api/v1/sql/execute'), { method: 'POST', body: JSON.stringify({ sql }) }, token),
  adviseSql: (sql: string, token: string) =>
    request<any>(gw('/api/gateway/sql/advise'), ai('/api/v1/sql/advise'), { method: 'POST', body: JSON.stringify({ sql }) }, token),
  getSqlTraces: () => request<any[]>(gw('/api/gateway/sql/traces'), ai('/api/v1/sql/traces')),
  getDbStats: () => request<any>(gw('/api/gateway/sql/db-stats'), ai('/api/v1/sql/db-stats')),
  getSqlBenchmarks: () => request<any>(gw('/api/gateway/sql/benchmarks'), ai('/api/v1/sql/benchmarks')),
  runSecurityScan: (scan_type: 'iam' | 'terraform' | 'dependencies', content: string, token: string) =>
    request<any>(gw('/api/gateway/security/scan'), ai('/api/v1/security/scan'), { method: 'POST', body: JSON.stringify({ scan_type, content }) }, token),
  getIamPosture: () => request<any>(gw('/api/gateway/security/iam-posture'), ai('/api/v1/security/iam-posture')),
  getComplianceScorecard: () => request<any>(gw('/api/gateway/governance/compliance-scorecard'), ai('/api/v1/governance/compliance-scorecard')),
  getServiceRiskAnalytics: () => request<any>(gw('/api/gateway/analytics/service-risk'), ai('/api/v1/analytics/service-risk')),
  getMlRegistry: () => request<any[]>(gw('/api/gateway/ml/registry'), ai('/api/v1/ml/registry')),
  redactPreview: (text: string) => request<any>(gw('/api/gateway/governance/redact-preview'), ai('/api/v1/governance/redact-preview'), { method: 'POST', body: JSON.stringify({ text }) }),
  scanRepoIac: () => request<any>(gw('/api/gateway/security/scan-repo-iac'), ai('/api/v1/security/scan-repo-iac')),
  getCves: () => request<any[]>(gw('/api/gateway/cves'), ai('/api/v1/cves')),
  getAuditLogs: () => request<any[]>(gw('/api/gateway/audit-logs'), ai('/api/v1/governance/audit')),
};
