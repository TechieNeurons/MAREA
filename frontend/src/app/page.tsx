"use client";

import { useState, useEffect, DragEvent } from "react";
import { useRouter } from "next/navigation";
import { UploadCloud, File, PlayCircle, Loader2, Trash2 } from "lucide-react";

type AnalysisHistory = {
  analysis_id: string;
  sample_name: string;
  sample_sha256: string;
  status: string;
  verdict: string;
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
          await new Promise(r => setTimeout(r, 1000));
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

  const getVerdictColor = (verdict: string) => {
    switch (verdict) {
      case "BENIGN": return "bg-green-500 text-white";
      case "MALICIOUS": return "bg-red-500 text-white";
      case "SUSPICIOUS": return "bg-yellow-500 text-gray-900";
      case "OBFUSCATED_INDETERMINATE": return "bg-gray-500 text-white";
      default: return "bg-gray-200 text-gray-700";
    }
  };

  return (
    <div className="min-h-screen bg-gray-50 p-8">
      <div className="max-w-6xl mx-auto space-y-8">
        <header className="flex justify-between items-end border-b pb-4 border-gray-200">
          <div>
            <h1 className="text-3xl font-bold text-gray-900">MAREA Dashboard</h1>
            <p className="text-gray-600 mt-1">Autonomous Multi-Agent Static Malware Analysis</p>
          </div>
        </header>

        <section className="bg-white p-6 rounded-lg shadow-sm border border-gray-200">
          <h2 className="text-lg font-semibold text-gray-800 mb-4">Analyze New Sample</h2>
          
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="md:col-span-2">
              <div 
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                className={`border-2 border-dashed rounded-lg p-10 flex flex-col items-center justify-center transition-colors cursor-pointer
                  ${isDragging ? "border-blue-500 bg-blue-50" : "border-gray-300 hover:border-gray-400 bg-gray-50"}`}
                onClick={() => document.getElementById("fileInput")?.click()}
              >
                <input 
                  type="file" 
                  id="fileInput" 
                  className="hidden" 
                  onChange={(e) => e.target.files && setFile(e.target.files[0])}
                />
                
                {file ? (
                  <div className="flex flex-col items-center space-y-2">
                    <File className="w-12 h-12 text-blue-600" />
                    <span className="font-medium text-gray-900">{file.name}</span>
                    <span className="text-sm text-gray-500">{(file.size / 1024).toFixed(2)} KB</span>
                  </div>
                ) : (
                  <div className="flex flex-col items-center space-y-2 text-gray-500">
                    <UploadCloud className="w-12 h-12 mb-2" />
                    <span className="font-medium">Drag and drop a sample here</span>
                    <span className="text-sm">or click to browse</span>
                  </div>
                )}
              </div>
            </div>

            <div className="flex flex-col justify-between space-y-4">
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">LLM Profile</label>
                <select 
                  value={llmProfile} 
                  onChange={(e) => setLlmProfile(e.target.value)}
                  className="block w-full rounded-md border-gray-300 shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm p-2 border"
                >
                  <option value="gemini">Gemini (Recommended)</option>
                  <option value="claude">Claude</option>
                  <option value="local">Local (Ollama)</option>
                </select>
                <p className="text-xs text-gray-500 mt-2">
                  Select the reasoning engine profile to drive the multi-agent analysis loop.
                </p>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">
                  Archive Password (for .zip samples)
                </label>
                <input
                  type="text"
                  value={archivePassword}
                  onChange={(e) => setArchivePassword(e.target.value)}
                  placeholder="e.g. infected"
                  className="block w-full rounded-md border-gray-300 shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm p-2 border font-mono"
                />
                <p className="text-xs text-gray-500 mt-1">
                  Optional password for password-protected ZIP archives.
                </p>
              </div>

              <button
                disabled={!file || isSubmitting}
                onClick={handleUpload}
                className="w-full flex justify-center items-center py-3 px-4 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {isSubmitting ? (
                  <><Loader2 className="animate-spin -ml-1 mr-2 h-5 w-5" /> Ingesting...</>
                ) : (
                  <><PlayCircle className="-ml-1 mr-2 h-5 w-5" /> Start Analysis</>
                )}
              </button>
            </div>
          </div>
        </section>

        <section className="bg-white rounded-lg shadow-sm border border-gray-200 overflow-hidden">
          <div className="px-6 py-4 border-b border-gray-200 bg-gray-50">
            <h2 className="text-lg font-semibold text-gray-800">Recent Analyses</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-200">
              <thead className="bg-white">
                <tr>
                  <th scope="col" className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Sample</th>
                  <th scope="col" className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Status</th>
                  <th scope="col" className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Verdict</th>
                  <th scope="col" className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Date</th>
                  <th scope="col" className="px-6 py-3 text-right text-xs font-medium text-gray-500 uppercase tracking-wider">Action</th>
                </tr>
              </thead>
              <tbody className="bg-white divide-y divide-gray-200">
                {history.map((item) => (
                  <tr key={item.analysis_id} className="hover:bg-gray-50">
                    <td className="px-6 py-4 whitespace-nowrap">
                      <div className="font-medium text-gray-900">{item.sample_name}</div>
                      <div className="text-xs text-gray-500 font-mono">{item.sample_sha256.substring(0, 16)}...</div>
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap">
                      <span className="px-2 inline-flex text-xs leading-5 font-semibold rounded-full bg-blue-100 text-blue-800">
                        {item.status}
                      </span>
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap">
                      <span className={`px-2 inline-flex text-xs leading-5 font-semibold rounded-full ${getVerdictColor(item.verdict)}`}>
                        {item.verdict}
                      </span>
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                      {new Date(item.created_at).toLocaleString()}
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-right text-sm font-medium space-x-3">
                      <button 
                        onClick={() => router.push(`/analyses/${item.analysis_id}`)}
                        className="text-blue-600 hover:text-blue-900 inline-flex items-center"
                      >
                        View &rarr;
                      </button>
                      <button
                        onClick={(e) => handleDelete(item.analysis_id, item.sample_name, e)}
                        className="text-red-500 hover:text-red-700 inline-flex items-center p-1 rounded hover:bg-red-50 transition-colors"
                        title="Delete analysis"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
                {history.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-6 py-8 text-center text-gray-500">
                      No analyses found. Submit a sample to get started.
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
