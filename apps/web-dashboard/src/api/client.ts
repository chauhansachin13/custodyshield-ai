const AI_API = import.meta.env.VITE_AI_ENGINE_URL || 'http://127.0.0.1:8000';
const JAVA_GW = import.meta.env.VITE_JAVA_GATEWAY_URL || 'http://127.0.0.1:8080';

async function request<T>(url: string, opts: RequestInit = {}, token?: string): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(opts.headers as Record<string, string> | undefined),
  };
  if (token) headers['Authorization'] = `Bearer ${token}`;
  const res = await fetch(url, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  login: (username: string, password: string) =>
    request<{ access_token: string; user: { username: string; role: string; department: string } }>(
      `${AI_API}/api/v1/auth/login`,
      { method: 'POST', body: JSON.stringify({ username, password }) },
    ),
  getHealthReady: () => request<any>(`${AI_API}/health/ready`),
  getGatewayHealth: () => request<any>(`${JAVA_GW}/api/gateway/health`).catch(() => ({ gateway: 'OFFLINE' })),
  getMlMetrics: () => request<any>(`${AI_API}/api/v1/ml/metrics`),
  runDriftCheck: (token: string) => request<any>(`${AI_API}/api/v1/ml/drift/check`, { method: 'POST' }, token),
  predictEvent: (payload: any, token: string) =>
    request<any>(`${AI_API}/api/v1/ml/predict`, { method: 'POST', body: JSON.stringify(payload) }, token),
  getIncidents: () => request<any[]>(`${AI_API}/api/v1/incidents`),
  escalateViaJavaGateway: (id: number, actor: string) =>
    request<any>(`${JAVA_GW}/api/gateway/incidents/${id}/escalate`, {
      method: 'POST',
      headers: { 'X-Actor': actor },
    }),
  decideIncident: (id: number, decision: 'APPROVE' | 'FALSE_POSITIVE', comment: string, token: string) =>
    request<any>(
      `${AI_API}/api/v1/incidents/${id}/decision`,
      { method: 'POST', body: JSON.stringify({ decision, comment }) },
      token,
    ),
  askCopilot: (question: string, token: string, incident_id?: number) =>
    request<any>(
      `${AI_API}/api/v1/copilot/query`,
      { method: 'POST', body: JSON.stringify({ question, incident_id }) },
      token,
    ),
  runRagEval: () => request<any>(`${AI_API}/api/v1/rag/evaluate`),
  executeSafeSql: (sql: string, token: string) =>
    request<any>(`${AI_API}/api/v1/sql/execute`, { method: 'POST', body: JSON.stringify({ sql }) }, token),
  getSqlBenchmarks: () => request<any>(`${AI_API}/api/v1/sql/benchmarks`),
  runSecurityScan: (scan_type: 'iam' | 'terraform', content: string, token: string) =>
    request<any>(`${AI_API}/api/v1/security/scan`, { method: 'POST', body: JSON.stringify({ scan_type, content }) }, token),
  getCves: () => request<any[]>(`${AI_API}/api/v1/cves`),
  getAuditLogs: () => request<any[]>(`${AI_API}/api/v1/governance/audit`),
};
