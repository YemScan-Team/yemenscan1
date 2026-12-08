import React, { useMemo, useState } from 'react';
import { Download, Eye, FileBarChart2, Plus, X } from 'lucide-react';
import { AiAnalysisItem, ReportItem, ScanJobItem } from '../types/yemscan';
import { downloadBackendReport } from '../services/yemscanApi';

interface ReportsPageProps {
  reports: ReportItem[];
  scans: ScanJobItem[];
  analyses: AiAnalysisItem[];
  onGenerateReport: (scanId: string, analysisId: string, type: 'Executive' | 'Technical') => void;
}

export const ReportsPage: React.FC<ReportsPageProps> = ({
  reports,
  scans,
  analyses,
  onGenerateReport,
}) => {
  const [tab, setTab] = useState<'all' | 'Executive' | 'Technical'>('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [selectedScanId, setSelectedScanId] = useState(scans[0]?.scanId || '');
  const [reportType, setReportType] = useState<'Executive' | 'Technical'>('Executive');
  const [previewReport, setPreviewReport] = useState<ReportItem | null>(null);

  const filtered = useMemo(() => {
    if (tab === 'all') return reports;
    return reports.filter((r) => r.type === tab);
  }, [reports, tab]);

  const completedAnalysisForScan = analyses.find(
    (a) => a.scanId === selectedScanId && a.status === 'Completed'
  );

  const handleDownload = async (r: ReportItem, format: 'markdown' | 'html' | 'json' = 'markdown') => {
    const rType = r.type === 'Technical' ? 'technical' : 'executive';
    try {
      await downloadBackendReport(r.scanId, format, rType);
    } catch {
      const content = [
        `YemScan ${r.type} Security Report`,
        `Report ID: ${r.reportId}`,
        `Scan ID: ${r.scanId}`,
        `Target: ${r.target}`,
        `Generated At: ${r.completedAt || r.createdAt}`,
        `--------------------------------------------------`,
        r.summaryText || 'Report generated from completed AI Analysis and verified findings.',
      ].join('\n');
      const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${r.reportId.toLowerCase()}.txt`;
      a.click();
      URL.revokeObjectURL(url);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-[#0F1E36] flex items-center gap-2">
            <FileBarChart2 className="w-5 h-5 text-[#2563EB]" />
            <span>Reports</span>
          </h1>
          <p className="text-xs text-slate-500">
            Executive and Technical reports generated from completed scan analyses
          </p>
        </div>
        <button
          type="button"
          onClick={() => setModalOpen(true)}
          className="px-3.5 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-[4px] flex items-center gap-1.5"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>Generate Report</span>
        </button>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-[#E2E8F0] pb-2">
        {(
          [
            { id: 'all', label: `All Reports (${reports.length})` },
            { id: 'Executive', label: `Executive Reports (${reports.filter((r) => r.type === 'Executive').length})` },
            { id: 'Technical', label: `Technical Reports (${reports.filter((r) => r.type === 'Technical').length})` },
          ] as const
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`px-3 py-1.5 text-xs font-semibold rounded-[4px] ${
              tab === t.id ? 'bg-[#0F1E36] text-white' : 'bg-white border border-[#E2E8F0] text-slate-700'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Table */}
      <div className="enterprise-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-[#E2E8F0] text-[11px] font-bold text-slate-600">
                <th className="py-2.5 px-3">Report ID</th>
                <th className="py-2.5 px-3">Scan / Target</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Created At</th>
                <th className="py-2.5 px-3">Size</th>
                <th className="py-2.5 px-3 text-center">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-xs">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    No Reports available yet.
                  </td>
                </tr>
              ) : (
                filtered.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50">
                    <td className="py-2.5 px-3 tabular-tech font-semibold text-[#0F1E36]">{r.reportId}</td>
                    <td className="py-2.5 px-3 tabular-tech text-[#2563EB]">{r.target}</td>
                    <td className="py-2.5 px-3 font-medium">{r.type}</td>
                    <td className="py-2.5 px-3 font-semibold">{r.status}</td>
                    <td className="py-2.5 px-3 tabular-tech text-slate-500">{r.createdAt}</td>
                    <td className="py-2.5 px-3 tabular-tech">{r.fileSize || '—'}</td>
                    <td className="py-2.5 px-3 text-center">
                      {r.status === 'Completed' ? (
                        <div className="flex items-center justify-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setPreviewReport(r)}
                            className="p-1.5 border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                            title="View"
                          >
                            <Eye className="w-3.5 h-3.5 text-[#2563EB]" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDownload(r, 'markdown')}
                            className="px-2 py-1 text-[10px] font-semibold border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100 inline-flex items-center gap-1"
                            title="Download Markdown (.md)"
                          >
                            <Download className="w-3 h-3 text-[#0F1E36]" />
                            <span>MD</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDownload(r, 'html')}
                            className="px-2 py-1 text-[10px] font-semibold border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                            title="Download HTML (.html)"
                          >
                            HTML
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDownload(r, 'json')}
                            className="px-2 py-1 text-[10px] font-semibold border border-[#E2E8F0] rounded-[4px] hover:bg-slate-100"
                            title="Download JSON (.json)"
                          >
                            JSON
                          </button>
                        </div>
                      ) : (
                        <span className="text-[11px] text-slate-400">Pending</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Generate Report Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-white border border-[#E2E8F0] rounded-[8px] p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2">
              <h3 className="text-sm font-bold text-[#0F1E36]">Generate Report</h3>
              <button type="button" onClick={() => setModalOpen(false)}>
                <X className="w-4 h-4 text-slate-500" />
              </button>
            </div>
            <div>
              <label className="block font-semibold mb-1">Select Scan</label>
              <select
                value={selectedScanId}
                onChange={(e) => setSelectedScanId(e.target.value)}
                className="w-full px-3 py-2 border border-[#E2E8F0] rounded-[4px] bg-white tabular-tech"
              >
                {scans.map((s) => (
                  <option key={s.scanId} value={s.scanId}>
                    {s.scanId} ({s.target})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-semibold mb-1">Report Type</label>
              <select
                value={reportType}
                onChange={(e) => setReportType(e.target.value as 'Executive' | 'Technical')}
                className="w-full px-3 py-2 border border-[#E2E8F0] rounded-[4px] bg-white"
              >
                <option value="Executive">Executive Report</option>
                <option value="Technical">Technical Report</option>
              </select>
            </div>
            {!completedAnalysisForScan ? (
              <div className="p-2.5 rounded-[4px] bg-amber-50 border border-amber-200 text-amber-800">
                A completed AI Analysis for this exact scan is required before generating a report.
              </div>
            ) : (
              <div className="p-2.5 rounded-[4px] bg-green-50 border border-green-200 text-[#16A34A]">
                Verified Analysis: <span className="tabular-tech font-semibold">{completedAnalysisForScan.modelName}</span>
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="px-3 py-1.5 border border-[#E2E8F0] rounded-[4px]"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!completedAnalysisForScan}
                onClick={() => {
                  if (completedAnalysisForScan) {
                    onGenerateReport(selectedScanId, completedAnalysisForScan.id, reportType);
                    setModalOpen(false);
                  }
                }}
                className="px-4 py-1.5 font-semibold text-white bg-[#2563EB] disabled:opacity-50 rounded-[4px]"
              >
                Generate Report
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Preview Report Modal */}
      {previewReport && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-white border border-[#E2E8F0] rounded-[8px] p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2">
              <span className="tabular-tech font-bold text-sm text-[#0F1E36]">
                {previewReport.reportId} ({previewReport.type})
              </span>
              <button type="button" onClick={() => setPreviewReport(null)}>
                <X className="w-4 h-4 text-slate-500" />
              </button>
            </div>
            <p className="text-slate-700 leading-relaxed whitespace-pre-wrap">
              {previewReport.summaryText || 'Executive/Technical report generated from verified scan findings.'}
            </p>
          </div>
        </div>
      )}
    </div>
  );
};
