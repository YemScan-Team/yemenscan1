export type UserRole = 'user' | 'admin';

export type AuthScreen = 'login' | 'register';

export type PageId =
  | 'dashboard'
  | 'newScan'
  | 'myScans'
  | 'scanDetails'
  | 'assets'
  | 'findings'
  | 'aiAnalysis'
  | 'reports'
  | 'accountSettings'
  | 'adminOverview'
  | 'adminUsers'
  | 'adminSettings'
  | 'adminLogs'
  | 'adminRepo';

export type ScanMode = 'sequential' | 'independent';

export type ToolId = 'subfinder' | 'naabu' | 'httpx' | 'kiterunner' | 'nuclei' | 'wapiti';

export type ScanJobStatus =
  | 'Created'
  | 'Scheduled'
  | 'Running'
  | 'Cancellation Requested'
  | 'Cancelled'
  | 'Scheduling Failed'
  | 'Completed'
  | 'Partially Completed'
  | 'Blocked — No Targets'
  | 'Failed';

export type ScanStageStatus =
  | 'Pending'
  | 'Running'
  | 'Completed'
  | 'Failed'
  | 'Blocked'
  | 'Skipped'
  | 'Cancelled';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';

export type ScopeStatus = 'in_scope_full' | 'third_party_passive' | 'external_redirect';

export type AssetType = 'domain' | 'host_port' | 'web_service' | 'api_endpoint';

export interface AuthUser {
  id: string;
  fullName: string;
  username: string;
  role: UserRole;
  status: 'Active' | 'Disabled';
  createdAt: string;
}

export interface ScanStageItem {
  id: string;
  name: string;
  tool: string;
  status: ScanStageStatus;
  startedAt?: string;
  finishedAt?: string;
  durationSec?: number;
  attemptCount: number;
  outputSummary: string;
  outputCount: number;
  reason?: string;
}

export interface ScanJobItem {
  scanId: string;
  target: string;
  mode: ScanMode;
  tool?: ToolId;
  status: ScanJobStatus;
  progressPercentage?: number;
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  assetsCount: number;
  findingsCount: number;
  isPartial?: boolean;
  nucleiVersion?: string;
  reason?: string;
  stages: ScanStageItem[];
}

export interface AssetItem {
  id: string;
  scanId: string;
  target: string;
  type: AssetType;
  value: string;
  scopeStatus: ScopeStatus;
  scopeReason: string;
  discoveredStage: string;
  discoveredAt: string;
  parentSource?: string;
  hostIp?: string;
  port?: number;
  protocol?: string;
  service?: string;
  statusCode?: number;
  title?: string;
  technologies?: string[];
  method?: string;
  contentLength?: number;
}

export interface FindingItem {
  id: string;
  scanId: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  asset: string;
  sources: string[];
  detectionStatus: 'Verified' | 'Unverified' | 'Observed';
  cveId?: string;
  cweId?: string;
  owaspCategory?: string;
  cvssScore?: number;
  cvssSource?: string;
  templateId?: string;
  stage?: string;
  evidenceRef?: string;
  remediation?: string;
  remediationSource?: 'Reference' | 'AI';
  detectedAt: string;
}

export interface ArtifactItem {
  id: string;
  scanId: string;
  artifactType:
    | 'Raw Output'
    | 'Selection Manifest'
    | 'Execution Metadata'
    | 'Execution Log'
    | 'Supporting Evidence';
  toolStage: string;
  fileFormat: 'JSON' | 'JSONL' | 'TXT' | 'LOG';
  size: string;
  createdAt: string;
  attempt: number;
  contentHash: string;
  protectionStatus: 'Original Raw (AES-256-GCM)' | 'Redacted Copy' | 'Unavailable';
  previewText?: string;
}

export interface AiAnalysisItem {
  id: string;
  scanId: string;
  target: string;
  modelName: string;
  status: 'Not Requested' | 'Created / Scheduled' | 'Running' | 'Completed' | 'Failed';
  createdAt: string;
  completedAt?: string;
  summary?: string;
  riskPriorities?: Array<{ title: string; reason: string; severity: SeverityLevel }>;
  recommendations?: Array<{ text: string; reference?: string }>;
  limitsNote?: string;
}

export interface ReportItem {
  id: string;
  reportId: string;
  scanId: string;
  target: string;
  analysisId: string;
  type: 'Executive' | 'Technical';
  status: 'Created' | 'Scheduled' | 'Running' | 'Completed' | 'Failed';
  createdAt: string;
  completedAt?: string;
  fileSize?: string;
  digest?: string;
  summaryText?: string;
}

export interface NucleiTemplateItem {
  templateId: string;
  name: string;
  severity: SeverityLevel;
  protocols: Array<'http' | 'ssl/tls' | 'headless' | 'dns' | 'network'>;
  tags: string[];
  cveIds: string[];
  securityStatus: 'Safe' | 'Review' | 'Blocked';
  sequentialEligible: boolean;
  independentEligible: boolean;
  engineValidationStatus: 'Validated' | 'Requires Headless' | 'Requires DAST' | 'OAST Deferred' | 'Auth Required';
  description: string;
  references: string[];
  requirements: string[];
}

export interface AdminUserRecord {
  userId: string;
  fullName: string;
  username: string;
  role: UserRole;
  status: 'Active' | 'Disabled';
  createdAt: string;
  updatedAt: string;
}

export interface AdminLogRecord {
  eventId: string;
  timestamp: string;
  category: 'Security Events' | 'Administrative Actions' | 'Operational Events';
  eventType: string;
  severity: 'Info' | 'Warning' | 'High' | 'Critical';
  actor: string;
  component: string;
  outcome: 'Success' | 'Denied' | 'Failed';
  summary: string;
}
