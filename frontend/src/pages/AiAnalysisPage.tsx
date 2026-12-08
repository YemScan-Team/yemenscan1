import React, { useState } from 'react';
import { AlertTriangle, Cpu, FileBarChart2, Loader2, RefreshCw, ShieldCheck } from 'lucide-react';
import { AiAnalysisItem, ScanJobItem } from '../types/yemscan';
import { SeverityBadge } from '../components/common/Badges';

interface AiAnalysisPageProps {
  scans: ScanJobItem[];
  analyses: AiAnalysisItem[];
  onGenerateAnalysis: (scanId: string) => Promise<void>;
  onViewFindingsForScan: (scanId: string) => void;
  onGenerateReportFromAnalysis: (scanId: string, analysisId: string) => void;
}

export const AiAnalysisPage: React.FC<AiAnalysisPageProps> = ({
  scans,
  analyses,
  onGenerateAnalysis,
  onViewFindingsForScan,
  onGenerateReportFromAnalysis,
}) => {
  const [selectedScanId, setSelectedScanId] = useState(scans[0]?.scanId || '');
  const [activeAnalysisId, setActiveAnalysisId] = useState<string | null>(analyses[0]?.id || null);
  const [subTab, setSubTab] = useState<'summary' | 'priorities' | 'recommendations' | 'details'>('summary');
  const [requesting, setRequesting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const validScans = scans.filter((s) =>
    ['Completed', 'Partially Completed'].includes(s.status)
  );
  const activeAnalysis = analyses.find((a) => a.id === activeAnalysisId) || analyses[0] || null;

  const handleRequest = async () => {
    const targetScanId = selectedScanId || validScans[0]?.scanId;
    if (!targetScanId) {
      setErrorMsg('Select a completed or partially completed scan with valid findings.');
      return;
    }
    const existing = analyses.find((a) => a.scanId === targetScanId && a.status === 'Completed');
    if (existing) {
      setActiveAnalysisId(existing.id);
      return;
    }
    setRequesting(true);
    setErrorMsg(null);
    try {
      await onGenerateAnalysis(targetScanId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'AI service unavailable.');
    } finally {
      setRequesting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="enterprise-card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-bold text-[#0F1E36] flex items-center gap-2">
              <Cpu className="w-5 h-5 text-[#2563EB]" />
              <span>AI Analysis</span>
            </h1>
            <p className="text-xs text-slate-500">
              AI-assisted interpretation of structured findings (helper only — does not override CVSS/CVE catalog)
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={selectedScanId}
              onChange={(e) => setSelectedScanId(e.target.value)}
              className="px-3 py-1.5 text-xs border border-[#E2E8F0] rounded-[4px] bg-white tabular-tech"
            >
              {validScans.length === 0 ? (
                <option value="">No eligible scans</option>
              ) : (
                validScans.map((s) => (
                  <option key={s.scanId} value={s.scanId}>
                    {s.scanId} ({s.target})
                  </option>
                ))
              )}
            </select>
            <button
              type="button"
              disabled={requesting || validScans.length === 0}
              onClick={handleRequest}
              className="px-3.5 py-1.5 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 rounded-[4px] flex items-center gap-1.5"
            >
              {requesting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Cpu className="w-3.5 h-3.5" />}
              <span>Generate Analysis</span>
            </button>
          </div>
        </div>

        <div className="p-2.5 rounded-[4px] bg-blue-50/70 border border-blue-200 text-xs text-[#0F1E36] flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-[#2563EB] shrink-0" />
          <span>
            Privacy Notice: Only structured, sanitized finding summaries are sent to the backend AI service. Raw secrets and full raw files are never transmitted from the browser.
          </span>
        </div>

        {errorMsg && (
          <div className="p-2.5 rounded-[4px] bg-red-50 border border-red-200 text-[#DC2626] text-xs flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}
      </div>

      {/* Analysis List */}
      <div className="enterprise-card overflow-hidden">
        <div className="px-4 py-2.5 border-b border-[#E2E8F0] text-xs font-bold text-[#0F1E36]">
          Analysis List
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                <th className="py-2 px-3">Scan ID</th>
                <th className="py-2 px-3">Target</th>
                <th className="py-2 px-3">Status</th>
                <th className="py-2 px-3">Model Name</th>
                <th className="py-2 px-3">Created At</th>
                <th className="py-2 px-3 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {analyses.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-500">
                    Not Requested — Select a completed scan and click Generate Analysis.
                  </td>
                </tr>
              ) : (
                analyses.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-50">
                    <td className="py-2 px-3 tabular-tech font-semibold">{a.scanId}</td>
                    <td className="py-2 px-3 tabular-tech text-[#2563EB]">{a.target}</td>
                    <td className="py-2 px-3 font-semibold">{a.status}</td>
                    <td className="py-2 px-3 tabular-tech">{a.modelName}</td>
                    <td className="py-2 px-3 tabular-tech text-slate-500">{a.createdAt}</td>
                    <td className="py-2 px-3 text-center">
                      <div className="flex items-center justify-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setActiveAnalysisId(a.id)}
                          className="px-2 py-1 text-[11px] border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                        >
                          View Analysis
                        </button>
                        {a.status === 'Failed' && (
                          <button
                            type="button"
                            onClick={() => onGenerateAnalysis(a.scanId)}
                            className="px-2 py-1 text-[11px] border border-amber-200 bg-amber-50 text-amber-800 rounded-[4px] inline-flex items-center gap-1"
                          >
                            <RefreshCw className="w-3 h-3" />
                            <span>Retry</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Analysis Details View */}
      {activeAnalysis && activeAnalysis.status === 'Completed' && (
        <div className="enterprise-card p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] pb-2">
            <div className="flex items-center gap-1.5">
              {(
                [
                  { id: 'summary', label: 'Summary' },
                  { id: 'priorities', label: 'Risk Priorities' },
                  { id: 'recommendations', label: 'Recommendations' },
                  { id: 'details', label: 'Analysis Details' },
                ] as const
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setSubTab(t.id)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
                    subTab === t.id ? 'bg-[#0F1E36] text-white' : 'bg-slate-100 text-slate-700'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2 text-xs">
              <button
                type="button"
                onClick={() => onViewFindingsForScan(activeAnalysis.scanId)}
                className="px-2.5 py-1.5 border border-[#E2E8F0] rounded-[4px] hover:bg-slate-50"
              >
                View Related Findings
              </button>
              <button
                type="button"
                onClick={() => onGenerateReportFromAnalysis(activeAnalysis.scanId, activeAnalysis.id)}
                className="px-3 py-1.5 font-semibold text-white bg-[#2563EB] rounded-[4px] flex items-center gap-1"
              >
                <FileBarChart2 className="w-3.5 h-3.5" />
                <span>Generate Report</span>
              </button>
            </div>
          </div>

          {subTab === 'summary' && (
            <div className="text-xs text-slate-700 leading-relaxed whitespace-pre-wrap">
              {activeAnalysis.summary}
            </div>
          )}

          {subTab === 'priorities' && (
            <div className="space-y-2 text-xs">
              {(activeAnalysis.riskPriorities || []).map((rp) => (
                <div key={rp.title} className="p-3 border border-[#E2E8F0] rounded-[6px] flex items-start justify-between gap-3">
                  <div>
                    <div className="font-bold text-[#0F1E36]">{rp.title}</div>
                    <div className="text-slate-600 mt-0.5">{rp.reason}</div>
                  </div>
                  <SeverityBadge severity={rp.severity} />
                </div>
              ))}
            </div>
          )}

          {subTab === 'recommendations' && (
            <ul className="space-y-2 text-xs">
              {(activeAnalysis.recommendations || []).map((rec, idx) => (
                <li key={idx} className="p-3 border border-[#E2E8F0] rounded-[6px]">
                  <div className="font-medium text-[#0F1E36]">{rec.text}</div>
                  {rec.reference && (
                    <div className="tabular-tech text-[11px] text-[#2563EB] mt-1">
                      Ref: {rec.reference}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}

          {subTab === 'details' && (
            <div className="p-3 bg-slate-50 border border-[#E2E8F0] rounded-[6px] text-xs space-y-1">
              <div><strong>Model:</strong> <span className="tabular-tech">{activeAnalysis.modelName}</span></div>
              <div><strong>Completed At:</strong> <span className="tabular-tech">{activeAnalysis.completedAt}</span></div>
              <div><strong>Scope Limits:</strong> {activeAnalysis.limitsNote || 'Based on structured findings for this scan only.'}</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
