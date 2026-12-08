import {
  AssetItem,
  AuthUser,
  FindingItem,
  NucleiTemplateItem,
  ScanJobItem,
  SeverityLevel,
  ToolId,
} from '../types/yemscan';

let _accessToken: string | null = null;

export function setAuthToken(token: string | null): void {
  _accessToken = token;
}

export function getAuthToken(): string | null {
  return _accessToken;
}

export function getAuthHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  if (_accessToken) {
    headers.Authorization = `Bearer ${_accessToken}`;
  }
  return headers;
}

export interface BackendUserDto {
  id: number;
  username: string;
  email: string;
  role: string;
  is_active: boolean;
  created_at?: string;
}

export interface LoginResponseDto {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_minutes: number;
  user: BackendUserDto;
}

export function mapBackendUserToAuthUser(u: BackendUserDto, fullNameOverride?: string): AuthUser {
  return {
    id: String(u.id),
    fullName: fullNameOverride || u.username,
    username: u.username,
    role: u.role === 'admin' ? 'admin' : 'user',
    status: u.is_active ? 'Active' : 'Disabled',
    createdAt: u.created_at ? u.created_at.slice(0, 16).replace('T', ' ') : '',
  };
}

export async function loginWithBackend(
  usernameOrEmail: string,
  password: string
): Promise<LoginResponseDto> {
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username_or_email: usernameOrEmail, password }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail =
      typeof payload.detail === 'string'
        ? payload.detail
        : res.status === 401
        ? 'Invalid credentials'
        : res.status === 403
        ? 'Account is disabled'
        : `Service error (HTTP ${res.status})`;
    throw new Error(detail);
  }
  const data = payload as LoginResponseDto;
  setAuthToken(data.access_token);
  return data;
}

export async function registerWithBackend(
  username: string,
  email: string,
  password: string
): Promise<BackendUserDto> {
  const res = await fetch('/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, email, password }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    let msg = `Registration failed (HTTP ${res.status})`;
    if (typeof payload.detail === 'string') {
      msg = payload.detail;
    } else if (Array.isArray(payload.detail) && payload.detail[0]?.msg) {
      msg = String(payload.detail[0].msg);
    }
    throw new Error(msg);
  }
  return payload as BackendUserDto;
}

export async function fetchCurrentUser(): Promise<BackendUserDto> {
  const res = await fetch('/api/auth/me', {
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  return payload as BackendUserDto;
}

export interface StartScanResponse {
  status: string;
  scan_id: string;
  target_domain: string;
  resolved_ips?: string[];
  scan_profile?: string;
  message?: string;
}

export interface BackendScanStatusData {
  scan_id: string;
  target_domain: string;
  status: string;
  current_stage: string;
  current_tool: string;
  progress_percentage: number;
  tool_statuses?: Record<string, string>;
  stats?: {
    subdomains_count?: number;
    open_ports_count?: number;
    live_urls_count?: number;
    api_endpoints_count?: number;
    vulnerabilities_count?: number;
    vuln_by_severity?: {
      critical?: number;
      high?: number;
      medium?: number;
      low?: number;
      info?: number;
    };
  };
  logs?: string[];
  is_completed?: boolean;
  has_error?: boolean;
  error_message?: string | null;
}

export async function startBackendScan(
  domain: string,
  scanProfile: 'safe' | 'dast_light' | 'deep' = 'safe'
): Promise<StartScanResponse> {
  const res = await fetch('/api/scans/start', {
    method: 'POST',
    headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ domain, scan_profile: scanProfile }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(payload.detail || payload.message || `HTTP ${res.status}`);
  }
  return payload as StartScanResponse;
}

export async function runBackendIndependentTool(
  tool: ToolId,
  targetInput: string,
  options: Record<string, string> = {}
): Promise<Record<string, unknown>> {
  const bodyMap: Record<ToolId, Record<string, unknown>> = {
    subfinder: { domain: targetInput },
    naabu: { target: targetInput, ...(options.portPreset ? { ports: options.portPreset } : {}) },
    httpx: { targets: [targetInput] },
    kiterunner: { target_url: targetInput },
    nuclei: { target_url: targetInput },
    wapiti: { target_url: targetInput, ...(options.wapitiModules ? { modules: options.wapitiModules } : {}) },
  };
  const res = await fetch(`/api/tools/${tool}`, {
    method: 'POST',
    headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(bodyMap[tool]),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg =
      typeof payload.detail === 'string'
        ? payload.detail
        : payload.detail?.message || payload.message || `HTTP ${res.status}`;
    throw new Error(msg);
  }
  return payload as Record<string, unknown>;
}

export async function fetchBackendScanStatus(scanId: string): Promise<BackendScanStatusData> {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/status`, {
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok || !payload.data) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  return payload.data as BackendScanStatusData;
}

export async function stopBackendScan(scanId: string): Promise<void> {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/stop`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
}

function normalizeSeverity(raw: unknown): SeverityLevel {
  const s = String(raw || 'unknown').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') {
    return s;
  }
  return 'unknown';
}

export async function fetchBackendAssets(scanId: string, target: string): Promise<AssetItem[]> {
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const items: AssetItem[] = [];
  const seenKeys = new Set<string>();

  const [discRes, epRes, resFallback] = await Promise.all([
    fetch(`/api/scans/${encodeURIComponent(scanId)}/discovery`, { headers: getAuthHeaders() }).catch(() => null),
    fetch(`/api/scans/${encodeURIComponent(scanId)}/endpoints`, { headers: getAuthHeaders() }).catch(() => null),
    fetch(`/api/scans/${encodeURIComponent(scanId)}/results`, { headers: getAuthHeaders() }).catch(() => null),
  ]);

  if (discRes && discRes.ok) {
    const disc = await discRes.json().catch(() => ({}));
    const subdomains: unknown[] = Array.isArray(disc.subdomains) ? disc.subdomains : [];
    subdomains.forEach((sub, idx) => {
      const val = String(sub);
      if (!val || seenKeys.has(`domain:${val}`)) return;
      seenKeys.add(`domain:${val}`);
      items.push({
        id: `ast-${scanId}-dom-${idx}`,
        scanId,
        target,
        type: 'domain',
        value: val,
        scopeStatus: 'in_scope_full',
        scopeReason: 'Subdomain within authorized root scope',
        discoveredStage: 'Subfinder',
        discoveredAt: now,
      });
    });

    const ports: unknown[] = Array.isArray(disc.open_ports) ? disc.open_ports : [];
    ports.forEach((port, idx) => {
      const val = String(port);
      if (!val || seenKeys.has(`port:${val}`)) return;
      seenKeys.add(`port:${val}`);
      items.push({
        id: `ast-${scanId}-prt-${idx}`,
        scanId,
        target,
        type: 'host_port',
        value: val,
        scopeStatus: 'in_scope_full',
        scopeReason: 'Open port on authorized host',
        discoveredStage: 'Naabu',
        discoveredAt: now,
      });
    });
  }

  if (epRes && epRes.ok) {
    const ep = await epRes.json().catch(() => ({}));
    const activeUrls: Array<Record<string, unknown>> = Array.isArray(ep.active_urls) ? ep.active_urls : [];
    activeUrls.forEach((rec, idx) => {
      const val = String(rec.url || target);
      if (!val || seenKeys.has(`web:${val}`)) return;
      seenKeys.add(`web:${val}`);
      const isTp = Boolean(rec.is_third_party);
      items.push({
        id: `ast-${scanId}-web-${idx}`,
        scanId,
        target,
        type: 'web_service',
        value: val,
        scopeStatus: isTp ? 'third_party_passive' : 'in_scope_full',
        scopeReason: isTp ? String(rec.provider || 'Third-party provider') : 'Primary target origin',
        discoveredStage: 'HTTPX',
        discoveredAt: now,
        statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
        title: rec.title ? String(rec.title) : undefined,
        technologies: Array.isArray(rec.tech) ? rec.tech.map(String) : undefined,
      });
    });

    const apiEps: Array<Record<string, unknown>> = Array.isArray(ep.api_endpoints) ? ep.api_endpoints : [];
    apiEps.forEach((rec, idx) => {
      const val = String(rec.url || rec.path || target);
      if (!val || seenKeys.has(`api:${val}`)) return;
      seenKeys.add(`api:${val}`);
      items.push({
        id: `ast-${scanId}-api-${idx}`,
        scanId,
        target,
        type: 'api_endpoint',
        value: val,
        scopeStatus: 'in_scope_full',
        scopeReason: 'Discovered API route',
        discoveredStage: 'Kiterunner',
        discoveredAt: now,
        statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
      });
    });
  }

  if (resFallback && resFallback.ok) {
    const payload = await resFallback.json().catch(() => ({}));
    const list: Array<Record<string, unknown>> = Array.isArray(payload.data) ? payload.data : [];
    list.forEach((rec, idx) => {
      const val = String(rec.url || rec.input || target);
      if (!val || seenKeys.has(`web:${val}`)) return;
      seenKeys.add(`web:${val}`);
      items.push({
        id: `ast-${scanId}-fb-${idx}`,
        scanId,
        target,
        type: 'web_service',
        value: val,
        scopeStatus: rec.is_third_party ? 'third_party_passive' : 'in_scope_full',
        scopeReason: rec.is_third_party ? 'Third-party provider' : 'Primary target origin',
        discoveredStage: 'HTTPX',
        discoveredAt: now,
        statusCode: typeof rec.status_code === 'number' ? rec.status_code : undefined,
        title: rec.title ? String(rec.title) : undefined,
        technologies: Array.isArray(rec.tech) ? rec.tech.map(String) : undefined,
      });
    });
  }

  return items;
}

export async function fetchBackendFindings(scanId: string): Promise<FindingItem[]> {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/vulnerabilities`, {
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(payload.detail || `HTTP ${res.status}`);
  }
  const rawList: Array<Record<string, unknown>> =
    (Array.isArray(payload.vulnerabilities) && payload.vulnerabilities) ||
    (Array.isArray(payload.data) && payload.data) ||
    [];

  return rawList.map((item, idx) => ({
    id: String(item.id || item.finding_id || `fnd-${scanId}-${idx}`),
    scanId,
    title: String(item.title || item.name || item.template_id || 'Security Finding'),
    description: String(item.description || item.owasp_category || 'Detected security issue'),
    severity: normalizeSeverity(item.severity),
    asset: String(item.url || item.matched_at || item.target || 'N/A'),
    sources: [String(item.tool || 'Nuclei')],
    detectionStatus: item.verified ? 'Verified' : 'Observed',
    cveId: item.cve_id ? String(item.cve_id) : undefined,
    cweId: item.cwe_id ? String(item.cwe_id) : undefined,
    owaspCategory: item.owasp_category ? String(item.owasp_category) : undefined,
    cvssScore: typeof item.cvss_score === 'number' ? item.cvss_score : undefined,
    cvssSource: item.cvss_score !== undefined ? 'NVD / Normalizer' : undefined,
    templateId: item.template_id ? String(item.template_id) : undefined,
    stage: item.tool ? String(item.tool) : undefined,
    evidenceRef: item.matched_at ? String(item.matched_at) : undefined,
    remediation: item.remediation ? String(item.remediation) : undefined,
    remediationSource: 'Reference',
    detectedAt: String(item.discovered_at || new Date().toISOString().slice(0, 16).replace('T', ' ')),
  }));
}


function mapBackendScanStatus(rawStatus: unknown, isCompleted?: boolean, hasError?: boolean): ScanJobItem['status'] {
  const s = String(rawStatus || '').toLowerCase();
  if (s === 'stopped' || s === 'cancelled' || s === 'canceled') return 'Cancelled';
  if (s === 'failed' || s === 'error') return 'Failed';
  if (s === 'partial' || s === 'partially_completed') return 'Partially Completed';
  if (s === 'blocked') return 'Blocked — No Targets';
  if (s === 'completed' || isCompleted) return hasError ? 'Partially Completed' : 'Completed';
  if (s === 'pending' || s === 'scheduled' || s === 'queued') return 'Scheduled';
  if (s === 'running' || s === 'in_progress') return 'Running';
  return 'Created';
}

export async function fetchAllBackendScans(): Promise<ScanJobItem[]> {
  const results: ScanJobItem[] = [];

  try {
    const res = await fetch('/api/scans', { headers: getAuthHeaders() });
    if (res.ok) {
      const payload = await res.json().catch(() => ({}));
      const list: Array<Record<string, unknown>> = Array.isArray(payload.scans) ? payload.scans : [];
      for (const s of list) {
        const stats = (s.stats || {}) as Record<string, unknown>;
        const isCompleted = Boolean(s.is_completed);
        const hasError = Boolean(s.has_error);
        const rawMode = String(s.mode || '').toLowerCase();
        const scanId = String(s.scan_id || '');
        const isIndependent = rawMode === 'independent' || scanId.startsWith('indep_') || scanId.startsWith('tool_');
        results.push({
          scanId,
          target: String(s.target_domain || s.target || 'unknown'),
          mode: isIndependent ? 'independent' : 'sequential',
          tool: s.tool ? (String(s.tool) as ToolId) : undefined,
          status: mapBackendScanStatus(s.status, isCompleted, hasError),
          progressPercentage: Number(s.progress ?? (isCompleted ? 100 : 0)),
          createdAt: String(s.created_at || '').slice(0, 16).replace('T', ' '),
          startedAt: String(s.created_at || '').slice(0, 16).replace('T', ' '),
          assetsCount:
            Number(stats.subdomains_count || 0) +
            Number(stats.open_ports_count || 0) +
            Number(stats.live_urls_count || 0) +
            Number(stats.api_endpoints_count || 0),
          findingsCount: Number(stats.vulnerabilities_count || 0),
          isPartial: String(s.status || '').toLowerCase() === 'partial',
          stages: [],
        });
      }
    }
  } catch {
    // ignore transient fetch errors
  }

  try {
    const nRes = await fetch('/api/tools/nuclei/scans', { headers: getAuthHeaders() });
    if (nRes.ok) {
      const nPayload = await nRes.json().catch(() => ({}));
      const nList: Array<Record<string, unknown>> = Array.isArray(nPayload.scans)
        ? nPayload.scans
        : Array.isArray(nPayload)
        ? nPayload
        : [];
      const seen = new Set(results.map((r) => r.scanId));
      for (const ns of nList) {
        const scanId = String(ns.scan_id || '');
        if (!scanId || seen.has(scanId)) continue;
        const isCompleted = Boolean(ns.is_completed) || String(ns.status || '').toLowerCase() === 'completed';
        results.push({
          scanId,
          target: String(ns.target || 'unknown'),
          mode: 'independent',
          tool: 'nuclei',
          status: mapBackendScanStatus(ns.status, isCompleted, Boolean(ns.has_error)),
          progressPercentage: Number(ns.progress_percentage ?? (isCompleted ? 100 : 0)),
          createdAt: String(ns.created_at || '').slice(0, 16).replace('T', ' '),
          startedAt: String(ns.started_at || ns.created_at || '').slice(0, 16).replace('T', ' '),
          assetsCount: 0,
          findingsCount: Number(ns.total_findings || ns.findings_count || 0),
          stages: [],
        });
      }
    }
  } catch {
    // ignore if nuclei scans endpoint is unavailable
  }

  return results;
}

export interface NucleiFiltersResponseDto {
  version_id: string;
  upstream_version: string;
  repository_status: string;
  severities: string[];
  protocols: string[];
  top_tags: Array<{ tag: string; count: number } | string>;
  total_tags_count: number;
  total_eligible_independent: number;
}

export async function fetchNucleiCatalogFilters(): Promise<NucleiFiltersResponseDto> {
  const res = await fetch('/api/tools/nuclei/filters', { headers: getAuthHeaders() });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as NucleiFiltersResponseDto;
}

export interface NucleiTemplateQueryParams {
  template_ids?: string[];
  name_search?: string[];
  cve_ids?: string[];
  tags?: string[];
  severities?: string[];
  protocols?: string[];
  page?: number;
  page_size?: number;
}

export interface NucleiTemplateQueryResult {
  total_matching: number;
  total_available: number;
  items: NucleiTemplateItem[];
}

export async function queryNucleiTemplates(
  params: NucleiTemplateQueryParams
): Promise<NucleiTemplateQueryResult> {
  const res = await fetch('/api/tools/nuclei/templates/query', {
    method: 'POST',
    headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      page: params.page ?? 1,
      page_size: params.page_size ?? 50,
      ...(params.template_ids?.length ? { template_ids: params.template_ids } : {}),
      ...(params.name_search?.length ? { name_search: params.name_search } : {}),
      ...(params.cve_ids?.length ? { cve_ids: params.cve_ids } : {}),
      ...(params.tags?.length ? { tags: params.tags } : {}),
      ...(params.severities?.length ? { severities: params.severities } : {}),
      ...(params.protocols?.length ? { protocols: params.protocols } : {}),
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      typeof payload.detail === 'string'
        ? payload.detail
        : payload.detail?.message || `HTTP ${res.status}`
    );
  }
  const rawItems: Array<Record<string, unknown>> = Array.isArray(payload.templates)
    ? payload.templates
    : Array.isArray(payload.items)
    ? payload.items
    : [];
  const items: NucleiTemplateItem[] = rawItems.map((t) => ({
    templateId: String(t.template_id || t.id || ''),
    name: String(t.name || t.template_id || 'Unnamed Template'),
    severity: normalizeSeverity(t.severity),
    protocols: Array.isArray(t.protocols)
      ? t.protocols.map((p) => String(p).toLowerCase() as 'http' | 'ssl/tls' | 'headless')
      : [String(t.protocol || 'http').toLowerCase() as 'http' | 'ssl/tls' | 'headless'],
    tags: Array.isArray(t.tags) ? t.tags.map(String) : [],
    cveIds: Array.isArray(t.cve_ids) ? t.cve_ids.map(String) : [],
    securityStatus: t.is_safe === false ? 'Review' : 'Safe',
    sequentialEligible: Boolean(t.sequential_eligible ?? true),
    independentEligible: Boolean(t.independent_eligible ?? true),
    engineValidationStatus: ((): NucleiTemplateItem['engineValidationStatus'] => {
      const vs = String(t.validation_status || 'Validated');
      if (
        vs === 'Requires Headless' ||
        vs === 'Requires DAST' ||
        vs === 'OAST Deferred' ||
        vs === 'Auth Required'
      ) {
        return vs;
      }
      return 'Validated';
    })(),
    description: String(t.description || ''),
    references: Array.isArray(t.references) ? t.references.map(String) : [],
    requirements: Array.isArray(t.requirements) ? t.requirements.map(String) : [],
  }));
  const totalCount = Number(
    payload.total_count ?? payload.total_matching ?? payload.total ?? items.length
  );
  return {
    total_matching: totalCount,
    total_available: Number(payload.total_eligible ?? payload.total_available ?? totalCount),
    items,
  };
}

export async function startBackendNucleiScan(
  target: string,
  templateIds: string[],
  versionId?: string
): Promise<{ scan_id: string; target: string; status: string }> {
  let resolvedVersionId = versionId;
  if (!resolvedVersionId) {
    const filters = await fetchNucleiCatalogFilters();
    resolvedVersionId = filters.version_id;
  }
  const res = await fetch('/api/tools/nuclei/scans', {
    method: 'POST',
    headers: getAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      version_id: resolvedVersionId,
      target,
      template_ids: templateIds,
      allow_partial_ready: true,
    }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg =
      typeof payload.detail === 'string'
        ? payload.detail
        : Array.isArray(payload.detail) && payload.detail[0]?.msg
        ? `${payload.detail[0].loc?.join('.') || 'field'}: ${payload.detail[0].msg}`
        : payload.detail?.message || `HTTP ${res.status}`;
    throw new Error(msg);
  }
  return payload as { scan_id: string; target: string; status: string };
}

export async function fetchBackendNucleiScanStatus(scanId: string): Promise<Record<string, unknown>> {
  const res = await fetch(`/api/tools/nuclei/scans/${encodeURIComponent(scanId)}/status`, {
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function fetchBackendNucleiScanResults(scanId: string): Promise<FindingItem[]> {
  const res = await fetch(`/api/tools/nuclei/scans/${encodeURIComponent(scanId)}/results`, {
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) return [];
  const rawList: Array<Record<string, unknown>> =
    (Array.isArray(payload.findings) && payload.findings) ||
    (Array.isArray(payload.results) && payload.results) ||
    [];
  return rawList.map((item, idx) => ({
    id: String(item.id || `nuc-${scanId}-${idx}`),
    scanId,
    title: String(item.name || item.title || item.template_id || 'Nuclei Finding'),
    description: String(item.description || 'Detected by independent Nuclei scan'),
    severity: normalizeSeverity(item.severity),
    asset: String(item.matched_at || item.url || item.host || 'N/A'),
    sources: ['Nuclei'],
    detectionStatus: 'Observed',
    cveId: item.cve_id ? String(item.cve_id) : undefined,
    templateId: item.template_id ? String(item.template_id) : undefined,
    stage: 'nuclei',
    evidenceRef: item.matched_at ? String(item.matched_at) : undefined,
    remediationSource: 'Reference',
    detectedAt: String(item.timestamp || new Date().toISOString().slice(0, 16).replace('T', ' ')),
  }));
}

export async function fetchStandaloneToolStatus(scanId: string): Promise<Record<string, unknown>> {
  const res = await fetch(`/api/tools/${encodeURIComponent(scanId)}/status`, {
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function fetchStandaloneToolResults(scanId: string): Promise<Record<string, unknown>> {
  const res = await fetch(`/api/tools/${encodeURIComponent(scanId)}/results`, {
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}

export async function stopBackendNucleiScan(scanId: string): Promise<void> {
  const res = await fetch(`/api/tools/nuclei/scans/${encodeURIComponent(scanId)}/stop`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
}

export async function deleteBackendScan(scanId: string): Promise<void> {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
  });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
}

export async function resumeBackendScan(scanId: string): Promise<void> {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/resume`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
}

export interface BackendAiReportDto {
  status: string;
  scan_id: string;
  report_type: string;
  model_used?: string;
  cached?: boolean;
  ai_report_markdown: string;
}

export async function fetchBackendAiReport(
  scanId: string,
  reportType: 'executive' | 'technical' = 'executive',
  refresh = false
): Promise<BackendAiReportDto> {
  const params = new URLSearchParams({
    report_type: reportType,
    refresh: String(refresh),
  });
  const res = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/ai-report?${params.toString()}`,
    { headers: getAuthHeaders() }
  );
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as BackendAiReportDto;
}

export async function downloadBackendReport(
  scanId: string,
  format: 'markdown' | 'html' | 'json',
  reportType: 'executive' | 'technical' = 'executive'
): Promise<void> {
  const params = format === 'json' ? '' : `?report_type=${encodeURIComponent(reportType)}`;
  const res = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/export/${format}${params}`,
    { headers: getAuthHeaders() }
  );
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `Export failed (HTTP ${res.status})`);
  }
  const blob = await res.blob();
  const ext = format === 'markdown' ? 'md' : format;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `YemenScan_${reportType}_${scanId}.${ext}`;
  a.click();
  URL.revokeObjectURL(url);
}

export async function fetchBackendHealth(): Promise<{
  apiHealthy: boolean;
  dockerAvailable: boolean;
  dbHealthy: boolean;
}> {
  const [healthRes, toolsRes] = await Promise.all([
    fetch('/api/health', { headers: getAuthHeaders() }).catch(() => null),
    fetch('/api/tools/status', { headers: getAuthHeaders() }).catch(() => null),
  ]);
  const toolsData = toolsRes && toolsRes.ok ? await toolsRes.json().catch(() => ({})) : {};
  const healthData = healthRes && healthRes.ok ? await healthRes.json().catch(() => ({})) : {};
  return {
    apiHealthy: Boolean((healthRes && healthRes.ok) || (toolsRes && toolsRes.ok)),
    dockerAvailable: Boolean(toolsData.docker_available),
    dbHealthy: Boolean(healthData.database === 'ok' || healthData.status === 'healthy' || (healthRes && healthRes.ok)),
  };
}

export async function fetchBackendTemplateVersions(): Promise<Array<Record<string, unknown>>> {
  const res = await fetch('/api/tools/nuclei/versions', { headers: getAuthHeaders() });
  if (!res.ok) return [];
  const payload = await res.json().catch(() => ({}));
  return Array.isArray(payload.versions) ? payload.versions : Array.isArray(payload) ? payload : [];
}

export async function fetchBackendTemplatesStatus(): Promise<Record<string, unknown>> {
  const res = await fetch('/api/templates/status', { headers: getAuthHeaders() });
  if (!res.ok) return {};
  return (await res.json().catch(() => ({}))) as Record<string, unknown>;
}

export async function triggerBackendTemplatesUpdate(): Promise<Record<string, unknown>> {
  const res = await fetch('/api/templates/update', {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${res.status}`);
  }
  return payload as Record<string, unknown>;
}
