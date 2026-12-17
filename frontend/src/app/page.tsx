"use client";

import { useState, useEffect, DragEvent } from "react";
import { useRouter } from "next/navigation";
import { UploadCloud, File, PlayCircle, Loader2, Trash2, Shield, ArrowRight } from "lucide-react";

type AnalysisHistory = {
  analysis_id: string;
  sample_name: string;
  sample_sha256: string;
  status: string;
  verdict: string;
  confidence_score?: number | null;
  created_at: string;
};

export default function Dashboard() {
  const router = useRouter();
  const [file, setFile] = useState<File | null>(null);
  const [archivePassword, setArchivePassword] = useState("");
  const [llmProfile, setLlmProfile] = useState("gemini");
  const [isDragging, setIsDragging] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [history, setHistory] = useState<AnalysisHistory[]>([]);

  useEffect(() => {
    fetchHistory();
  }, []);

  const fetchHistory = async () => {
    try {
      const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"}/api/v1/analyses`);
      if (res.ok) {
        setHistory(await res.json());
      }
    } catch (e) {
      console.error("Failed to fetch history", e);
    }
  };

  const handleDelete = async (analysisId: string, sampleName: string, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!confirm(`Are you sure you want to delete analysis for "${sampleName}"? All related artifacts and files will be permanently removed.`)) {
      return;
    }
    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
      const res = await fetch(`${apiUrl}/api/v1/analyses/${analysisId}`, {
        method: "DELETE",
      });
      if (res.ok) {
        setHistory((prev) => prev.filter((item) => item.analysis_id !== analysisId));
      } else {
        alert("Failed to delete analysis.");
      }
    } catch (err) {
      console.error("Failed to delete analysis", err);
      alert("Error deleting analysis.");
    }
  };

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => {
    setIsDragging(false);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      setFile(e.dataTransfer.files[0]);
    }
  };

  const handleUpload = async () => {
    if (!file) return;
    setIsSubmitting(true);
    const formData = new FormData();
    formData.append("file", file);
    formData.append("llm_profile", llmProfile);
    if (archivePassword.trim()) {
      formData.append("archive_password", archivePassword.trim());
    }

    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
      const res = await fetch(`${apiUrl}/api/v1/analyses`, {
        method: "POST",
        body: formData,
      });
      if (res.ok) {
        const data = await res.json();
        const analysisId = data.analysis_id;

        // Poll until READY_FOR_AGENTS
        let status = "PENDING_TRIAGE";
        while (status === "PENDING_TRIAGE" || status === "TRIAGING") {
          await new Promise((r) => setTimeout(r, 1000));
          const statusRes = await fetch(`${apiUrl}/api/v1/analyses/${analysisId}`);
          if (statusRes.ok) {
            const statusData = await statusRes.json();
            status = statusData.status;
          } else {
            break;
          }
        }

        if (status === "READY_FOR_AGENTS") {
          await fetch(`${apiUrl}/api/v1/analyses/${analysisId}/run-agents`, { method: "POST" });
        }

        router.push(`/analyses/${analysisId}`);
      } else {
        alert("Upload failed.");
        setIsSubmitting(false);
      }
    } catch (e) {
      console.error(e);
      alert("Error submitting sample.");
      setIsSubmitting(false);
    }
  };

  const getVerdictBadge = (verdict?: string, confidenceScore?: number | null) => {
    const v = (verdict || "PENDING").toUpperCase();
    const confStr = confidenceScore !== null && confidenceScore !== undefined ? ` (${(confidenceScore * 100).toFixed(0)}%)` : "";

    switch (v) {
      case "MALICIOUS":
        return (
          <span className="px-2.5 py-0.5 inline-flex text-xs font-semibold rounded-md bg-rose-950/70 text-rose-300 border border-rose-800">
            MALICIOUS{confStr}
          </span>
        );
      case "SUSPICIOUS":
        return (
          <span className="px-2.5 py-0.5 inline-flex text-xs font-semibold rounded-md bg-amber-950/70 text-amber-300 border border-amber-800">
            SUSPICIOUS{confStr}
          </span>
        );
      case "BENIGN":
        return (
          <span className="px-2.5 py-0.5 inline-flex text-xs font-semibold rounded-md bg-emerald-950/70 text-emerald-300 border border-emerald-800">
            BENIGN{confStr}
          </span>
        );
      case "OBFUSCATED_INDETERMINATE":
        return (
          <span className="px-2.5 py-0.5 inline-flex text-xs font-semibold rounded-md bg-purple-950/70 text-purple-300 border border-purple-800">
            OBFUSCATED{confStr}
          </span>
        );
      default:
        return (
          <span className="px-2.5 py-0.5 inline-flex text-xs font-semibold rounded-md bg-slate-800 text-slate-400 border border-slate-700">
            PENDING
          </span>
        );
    }
  };

  const getStatusBadge = (status: string) => {
    const isDone = status === "COMPLETED";
    const isFailed = status === "FAILED";
    const colorClass = isDone
      ? "bg-emerald-950/60 text-emerald-300 border-emerald-800"
      : isFailed
      ? "bg-rose-950/60 text-rose-300 border-rose-800"
      : "bg-blue-950/60 text-blue-300 border-blue-800";

    return (
      <span className={`px-2 py-0.5 inline-flex text-xs font-medium rounded border ${colorClass}`}>
        {status}
      </span>
    );
  };

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 p-6 md:p-8">
      <div className="max-w-6xl mx-auto space-y-8">
        {/* Header */}
        <header className="flex justify-between items-center border-b pb-5 border-slate-800">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 bg-blue-600/10 border border-blue-500/20 rounded-lg">
              <Shield className="w-7 h-7 text-blue-400" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
                MAREA
                <span className="text-xs font-medium px-2 py-0.5 rounded bg-blue-900/60 border border-blue-700 text-blue-300">
                  Dual-Graph v2
                </span>
              </h1>
              <p className="text-sm text-slate-400 mt-0.5">
                Autonomous Multi-Agent Static Reverse Engineering & Detection Platform
              </p>
            </div>
          </div>
        </header>

        {/* Upload Card */}
        <section className="bg-slate-900/90 p-6 rounded-xl shadow-lg border border-slate-800">
          <h2 className="text-base font-semibold text-slate-200 mb-4 flex items-center">
            <UploadCloud className="w-5 h-5 mr-2 text-blue-400" /> Ingest & Analyze Sample
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="md:col-span-2">
              <div
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                className={`border-2 border-dashed rounded-xl p-8 flex flex-col items-center justify-center transition-all cursor-pointer min-h-[220px]
                  ${
                    isDragging
                      ? "border-blue-500 bg-blue-950/30"
                      : "border-slate-700 hover:border-slate-600 bg-slate-950/60"
                  }`}
                onClick={() => document.getElementById("fileInput")?.click()}
              >
                <input
                  type="file"
                  id="fileInput"
                  className="hidden"
                  onChange={(e) => e.target.files && setFile(e.target.files[0])}
                />

                {file ? (
                  <div className="flex flex-col items-center space-y-2 text-center">
                    <div className="p-3 bg-blue-600/20 rounded-xl">
                      <File className="w-10 h-10 text-blue-400" />
                    </div>
                    <span className="font-semibold text-slate-100 max-w-sm truncate" title={file.name}>
                      {file.name}
                    </span>
                    <span className="text-xs text-slate-400">{(file.size / 1024).toFixed(1)} KB</span>
                    <span className="text-xs text-blue-400 underline pt-1">Click or drop to replace</span>
                  </div>
                ) : (
                  <div className="flex flex-col items-center space-y-2 text-slate-400 text-center">
                    <UploadCloud className="w-10 h-10 mb-1 text-slate-500" />
                    <span className="font-medium text-slate-200">Drag & drop PE, ELF, or password-protected .zip</span>
                    <span className="text-xs text-slate-500">Purely static execution. Safe, isolated extraction.</span>
                  </div>
                )}
              </div>
            </div>

            <div className="flex flex-col justify-between space-y-4 bg-slate-950/50 p-4 rounded-xl border border-slate-800/80">
              <div>
                <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                  Reasoning Engine
                </label>
                <select
                  value={llmProfile}
                  onChange={(e) => setLlmProfile(e.target.value)}
                  className="block w-full rounded-lg bg-slate-900 border border-slate-700 shadow-sm focus:border-blue-500 focus:ring-1 focus:ring-blue-500 text-sm p-2 text-slate-200"
                >
                  <option value="gemini">Gemini (Recommended)</option>
                  <option value="claude">Claude</option>
                  <option value="local">Local (Ollama)</option>
                </select>
                <p className="text-[11px] text-slate-500 mt-1">
                  Drives Planner, GhidraWorker, Skeptic, and DetectionEngineer.
                </p>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-1.5">
                  Archive Password (for ZIPs)
                </label>
                <input
                  type="text"
                  value={archivePassword}
                  onChange={(e) => setArchivePassword(e.target.value)}
                  placeholder="e.g. infected / malware"
                  className="block w-full rounded-lg bg-slate-900 border border-slate-700 shadow-sm focus:border-blue-500 focus:ring-1 focus:ring-blue-500 text-sm p-2 text-slate-200 font-mono placeholder:text-slate-600"
                />
                <p className="text-[11px] text-slate-500 mt-1">
                  Protected AES-256 / ZipCrypto payload unpacking.
                </p>
              </div>

              <button
                disabled={!file || isSubmitting}
                onClick={handleUpload}
                className="w-full flex justify-center items-center py-2.5 px-4 border border-transparent rounded-lg shadow-md text-sm font-semibold text-white bg-blue-600 hover:bg-blue-500 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
              >
                {isSubmitting ? (
                  <>
                    <Loader2 className="animate-spin -ml-1 mr-2 h-4 w-4" /> Ingesting & Triaging...
                  </>
                ) : (
                  <>
                    <PlayCircle className="-ml-1 mr-2 h-4 w-4" /> Start Reverse Engineering
                  </>
                )}
              </button>
            </div>
          </div>
        </section>

        {/* Recent Analyses Table */}
        <section className="bg-slate-900/90 rounded-xl shadow-lg border border-slate-800 overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 bg-slate-950/60 flex justify-between items-center">
            <h2 className="text-base font-semibold text-slate-200">Recent Analyses</h2>
            <span className="text-xs text-slate-400 font-mono">{history.length} session{history.length === 1 ? "" : "s"}</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full divide-y divide-slate-800 table-fixed">
              <thead className="bg-slate-950">
                <tr>
                  <th scope="col" className="w-[40%] px-6 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">
                    Sample / SHA-256
                  </th>
                  <th scope="col" className="w-[15%] px-4 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">
                    Status
                  </th>
                  <th scope="col" className="w-[20%] px-4 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">
                    Verdict
                  </th>
                  <th scope="col" className="w-[15%] px-4 py-3 text-left text-xs font-semibold text-slate-400 uppercase tracking-wider">
                    Date
                  </th>
                  <th scope="col" className="w-[10%] px-6 py-3 text-right text-xs font-semibold text-slate-400 uppercase tracking-wider">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 bg-slate-900/60">
                {history.map((item) => (
                  <tr
                    key={item.analysis_id}
                    onClick={() => router.push(`/analyses/${item.analysis_id}`)}
                    className="hover:bg-slate-800/60 transition-colors cursor-pointer group"
                  >
                    <td className="px-6 py-3.5">
                      <div
                        className="font-medium text-slate-100 truncate max-w-[280px] sm:max-w-[340px] lg:max-w-[420px] group-hover:text-blue-400 transition-colors"
                        title={item.sample_name}
                      >
                        {item.sample_name}
                      </div>
                      <div className="text-xs text-slate-400 font-mono truncate max-w-[280px] sm:max-w-[340px] lg:max-w-[420px]">
                        {item.sample_sha256}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      {getStatusBadge(item.status)}
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap">
                      {getVerdictBadge(item.verdict, item.confidence_score)}
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap text-xs text-slate-400">
                      {new Date(item.created_at).toLocaleString()}
                    </td>
                    <td className="px-6 py-3.5 whitespace-nowrap text-right text-sm font-medium">
                      <div className="flex items-center justify-end space-x-2">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            router.push(`/analyses/${item.analysis_id}`);
                          }}
                          className="text-blue-400 hover:text-blue-300 text-xs font-semibold inline-flex items-center p-1 rounded hover:bg-slate-800 transition-colors"
                          title="Open analysis workspace"
                        >
                          View <ArrowRight className="w-3.5 h-3.5 ml-1" />
                        </button>
                        <button
                          onClick={(e) => handleDelete(item.analysis_id, item.sample_name, e)}
                          className="text-rose-400 hover:text-rose-300 inline-flex items-center p-1.5 rounded hover:bg-rose-950/60 transition-colors"
                          title="Delete analysis"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {history.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-6 py-12 text-center text-slate-400">
                      No analyses found. Ingest a sample above to start reverse engineering.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
