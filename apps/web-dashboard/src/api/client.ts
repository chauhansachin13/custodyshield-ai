const JAVA_GW = import.meta.env.VITE_JAVA_GATEWAY_URL || 'http://127.0.0.1:8090';
const AI_API = import.meta.env.VITE_AI_ENGINE_URL || 'http://127.0.0.1:8000';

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
      `${JAVA_GW}/api/gateway/auth/login`,
      `${AI_API}/api/v1/auth/login`,
      { method: 'POST', body: JSON.stringify({ username, password }) },
    ),
  getHealthReady: () => request<any>(`${AI_API}/health/ready`, null),
  getGatewayHealth: () => request<any>(`${JAVA_GW}/api/gateway/health`, null).catch(() => ({ gateway: 'OFFLINE' })),
  getGatewaySummary: () => request<any>(`${JAVA_GW}/api/gateway/dashboard/summary`, null).catch(() => null),
  getMlMetrics: () => request<any>(`${JAVA_GW}/api/gateway/ml/metrics`, `${AI_API}/api/v1/ml/metrics`),
  runDriftCheck: (token: string) => request<any>(`${JAVA_GW}/api/gateway/ml/drift/check`, `${AI_API}/api/v1/ml/drift/check`, { method: 'POST' }, token),
  simulateDrift: (token: string) => request<any>(`${JAVA_GW}/api/gateway/ml/drift/simulate`, `${AI_API}/api/v1/ml/drift/simulate`, { method: 'POST' }, token),
  classifyTextLora: (text: string, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/ml/classify-text`, `${AI_API}/api/v1/ml/classify-text`, { method: 'POST', body: JSON.stringify({ text }) }, token),
  retrainMl: (token: string) => request<any>(`${JAVA_GW}/api/gateway/ml/retrain`, `${AI_API}/api/v1/ml/retrain`, { method: 'POST' }, token),
  toggleChaos: (mode: 'degrade_ml' | 'restore_ml', token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/ops/chaos`, `${AI_API}/api/v1/ops/chaos`, { method: 'POST', body: JSON.stringify({ mode }) }, token),
  predictEvent: (payload: any, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/ml/predict`, `${AI_API}/api/v1/ml/predict`, { method: 'POST', body: JSON.stringify(payload) }, token),
  ingestBatch: (events: any[], token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/monitoring/ingest-batch`, `${AI_API}/api/v1/monitoring/ingest-batch`, { method: 'POST', body: JSON.stringify({ events }) }, token),
  getIncidents: () => request<any[]>(`${JAVA_GW}/api/gateway/incidents`, `${AI_API}/api/v1/incidents`),
  escalateViaJavaGateway: (id: number, actor: string) =>
    request<any>(`${JAVA_GW}/api/gateway/incidents/${id}/escalate`, null, { method: 'POST', headers: { 'X-Actor': actor } }),
  decideIncident: (id: number, decision: 'APPROVE' | 'FALSE_POSITIVE', comment: string, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/incidents/${id}/decision`, `${AI_API}/api/v1/incidents/${id}/decision`, { method: 'POST', body: JSON.stringify({ decision, comment }) }, token),
  reopenIncident: (id: number, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/incidents/${id}/reopen`, `${AI_API}/api/v1/incidents/${id}/reopen`, { method: 'POST' }, token),
  clearCopilotHistory: (sessionId: string, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/copilot/history?sessionId=${encodeURIComponent(sessionId)}`, `${AI_API}/api/v1/copilot/history?session_id=${encodeURIComponent(sessionId)}`, { method: 'DELETE' }, token),
  scanRepoSbom: () => request<any>(`${JAVA_GW}/api/gateway/security/scan-repo-sbom`, `${AI_API}/api/v1/security/scan-repo-sbom`),
  getTickets: () => request<any[]>(`${JAVA_GW}/api/gateway/tickets`, `${AI_API}/api/v1/automation/tickets`),
  createTicket: (payload: any, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/tickets`, `${AI_API}/api/v1/automation/tickets`, { method: 'POST', body: JSON.stringify(payload) }, token),
  executeTicket: (id: number, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/tickets/${id}/execute`, `${AI_API}/api/v1/automation/tickets/${id}/execute`, { method: 'POST' }, token),
  askCopilot: (question: string, session_id: string, token: string, incident_id?: number) =>
    request<any>(`${JAVA_GW}/api/gateway/copilot/ask`, `${AI_API}/api/v1/copilot/query`, { method: 'POST', body: JSON.stringify({ question, session_id, incident_id }) }, token),
  getCopilotHistory: (sessionId: string) =>
    request<any[]>(`${JAVA_GW}/api/gateway/copilot/history?sessionId=${encodeURIComponent(sessionId)}`, `${AI_API}/api/v1/copilot/history?session_id=${encodeURIComponent(sessionId)}`),
  runRagEval: () => request<any>(`${JAVA_GW}/api/gateway/rag/evaluate`, `${AI_API}/api/v1/rag/evaluate`),
  getPromptAb: () => request<any>(`${JAVA_GW}/api/gateway/prompts/ab`, `${AI_API}/api/v1/prompts/ab`),
  executeSafeSql: (sql: string, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/sql/execute`, `${AI_API}/api/v1/sql/execute`, { method: 'POST', body: JSON.stringify({ sql }) }, token),
  adviseSql: (sql: string, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/sql/advise`, `${AI_API}/api/v1/sql/advise`, { method: 'POST', body: JSON.stringify({ sql }) }, token),
  getSqlTraces: () => request<any[]>(`${JAVA_GW}/api/gateway/sql/traces`, `${AI_API}/api/v1/sql/traces`),
  getDbStats: () => request<any>(`${JAVA_GW}/api/gateway/sql/db-stats`, `${AI_API}/api/v1/sql/db-stats`),
  getSqlBenchmarks: () => request<any>(`${JAVA_GW}/api/gateway/sql/benchmarks`, `${AI_API}/api/v1/sql/benchmarks`),
  runSecurityScan: (scan_type: 'iam' | 'terraform' | 'dependencies', content: string, token: string) =>
    request<any>(`${JAVA_GW}/api/gateway/security/scan`, `${AI_API}/api/v1/security/scan`, { method: 'POST', body: JSON.stringify({ scan_type, content }) }, token),
  getIamPosture: () => request<any>(`${JAVA_GW}/api/gateway/security/iam-posture`, `${AI_API}/api/v1/security/iam-posture`),
  getComplianceScorecard: () => request<any>(`${JAVA_GW}/api/gateway/governance/compliance-scorecard`, `${AI_API}/api/v1/governance/compliance-scorecard`),
  getServiceRiskAnalytics: () => request<any>(`${JAVA_GW}/api/gateway/analytics/service-risk`, `${AI_API}/api/v1/analytics/service-risk`),
  getMlRegistry: () => request<any[]>(`${JAVA_GW}/api/gateway/ml/registry`, `${AI_API}/api/v1/ml/registry`),
  redactPreview: (text: string) => request<any>(`${JAVA_GW}/api/gateway/governance/redact-preview`, `${AI_API}/api/v1/governance/redact-preview`, { method: 'POST', body: JSON.stringify({ text }) }),
  scanRepoIac: () => request<any>(`${JAVA_GW}/api/gateway/security/scan-repo-iac`, `${AI_API}/api/v1/security/scan-repo-iac`),
  getCves: () => request<any[]>(`${JAVA_GW}/api/gateway/cves`, `${AI_API}/api/v1/cves`),
  getAuditLogs: () => request<any[]>(`${JAVA_GW}/api/gateway/audit-logs`, `${AI_API}/api/v1/governance/audit`),
};
