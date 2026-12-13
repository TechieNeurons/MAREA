"use client";

import { useEffect, useState, useRef, Suspense } from "react";
import { useParams } from "next/navigation";
import { PlayCircle, Download, FileText, ArrowLeft, Loader2, CheckCircle, AlertTriangle } from "lucide-react";
import Link from "next/link";
import MermaidDiagram from "@/components/MermaidDiagram";
import DualGraphViewer from "@/components/DualGraphViewer";

function Workspace() {
  const params = useParams();
  const id = params?.id as string;
  const [analysis, setAnalysis] = useState<any>(null);
  const [report, setReport] = useState<any>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [activeTab, setActiveTab] = useState("executive");
  const logsEndRef = useRef<HTMLDivElement>(null);
  const [isAgentsRunning, setIsAgentsRunning] = useState(false);

  useEffect(() => {
    if (!id) return;
    fetchAnalysis();
    const sse = new EventSource(`${process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"}/api/v1/analyses/${id}/stream`);
    
    sse.addEventListener("status_change", (e) => {
      const data = JSON.parse(e.data);
      setLogs(prev => [...prev, `[STATUS] -> ${data.status}`]);
      fetchAnalysis();
    });
    
    sse.addEventListener("agent_step", (e) => {
      const data = JSON.parse(e.data);
      setLogs(prev => [...prev, `[${data.agent}] ${data.action || data.instruction}`]);
    });
    
    sse.addEventListener("agent_output", (e) => {
      const data = JSON.parse(e.data);
      if (data.reasoning) {
        setLogs(prev => [...prev, `[${data.agent}] Reasoning: ${data.reasoning}`]);
      } else if (data.verdict) {
         setLogs(prev => [...prev, `[${data.agent}] Verdict: ${data.verdict} (Conf: ${data.confidence_score})`]);
      }
    });

    return () => {
      sse.close();
    };
  }, [id]);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  const fetchAnalysis = async () => {
    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
      const res = await fetch(`${apiUrl}/api/v1/analyses/${id}`);
      if (res.ok) {
        const data = await res.json();
        setAnalysis(data);
        if (data.status === "COMPLETED") {
          fetchReport();
          setIsAgentsRunning(false);
        } else if (data.status === "READY_FOR_AGENTS" || data.status === "PENDING_TRIAGE" || data.status === "TRIAGING") {
           setIsAgentsRunning(false);
        } else {
           setIsAgentsRunning(true);
        }
      }
    } catch (e) {
      console.error(e);
    }
  };

  const fetchReport = async () => {
    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
      const res = await fetch(`${apiUrl}/api/v1/analyses/${id}/report`);
      if (res.ok) {
        setReport(await res.json());
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleRunAgents = async () => {
    setIsAgentsRunning(true);
    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
      await fetch(`${apiUrl}/api/v1/analyses/${id}/run-agents`, { method: "POST" });
    } catch (e) {
      console.error(e);
      setIsAgentsRunning(false);
    }
  };

  if (!analysis) {
    return <div className="p-8 flex items-center justify-center"><Loader2 className="animate-spin text-gray-500 w-8 h-8" /></div>;
  }

  const getVerdictColor = (verdict: string) => {
    switch (verdict) {
      case "BENIGN": return "bg-green-100 text-green-800 border-green-200";
      case "MALICIOUS": return "bg-red-100 text-red-800 border-red-200";
      case "SUSPICIOUS": return "bg-yellow-100 text-yellow-800 border-yellow-200";
      default: return "bg-gray-100 text-gray-800 border-gray-200";
    }
  };

  const rootArtifact = analysis.artifacts?.[0];
  const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

  return (
    <div className="min-h-screen bg-gray-50">
      <header className="bg-white border-b border-gray-200 sticky top-0 z-20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-4">
              <Link href="/" className="text-gray-400 hover:text-gray-600">
                <ArrowLeft className="w-5 h-5" />
              </Link>
              <div>
                <h1 className="text-xl font-bold text-gray-900 flex items-center">
                  {analysis.sample_name}
                  {analysis.verdict !== "PENDING" && (
                    <span className={`ml-3 px-2.5 py-0.5 rounded-md text-sm font-semibold border ${getVerdictColor(analysis.verdict)}`}>
                      {analysis.verdict} {(analysis.confidence_score * 100).toFixed(0)}%
                    </span>
                  )}
                </h1>
                <div className="text-sm text-gray-500 font-mono mt-1">
                  {analysis.sample_sha256} | {rootArtifact?.file_type} | {((rootArtifact?.size_bytes || 0) / 1024).toFixed(2)} KB
                </div>
              </div>
            </div>
            
            <div className="flex space-x-3">
              {analysis.status === "READY_FOR_AGENTS" && !isAgentsRunning && (
                 <button
                 onClick={handleRunAgents}
                 className="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-blue-600 hover:bg-blue-700"
               >
                 <PlayCircle className="mr-2 -ml-1 h-4 w-4" />
                 Run Agents
               </button>
              )}
              {isAgentsRunning && (
                <span className="inline-flex items-center px-4 py-2 text-sm font-medium text-gray-600 bg-gray-100 rounded-md">
                   <Loader2 className="mr-2 h-4 w-4 animate-spin" /> Analyzing...
                </span>
              )}

              {report && (
                <>
                  {report.gzf_export_path && rootArtifact && (
                    <a
                      href={`${apiUrl}/api/v1/analyses/${id}/artifacts/${rootArtifact.id}/ghidra-gzf`}
                      className="inline-flex items-center px-4 py-2 border border-gray-300 text-sm font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50 shadow-sm"
                    >
                      <Download className="mr-2 -ml-1 h-4 w-4" />
                      Ghidra .gzf
                    </a>
                  )}
                  <a
                    href={`${apiUrl}/api/v1/analyses/${id}/report.pdf`}
                    className="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-gray-800 hover:bg-gray-900"
                  >
                    <FileText className="mr-2 -ml-1 h-4 w-4" />
                    Export PDF
                  </a>
                </>
              )}
            </div>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 flex gap-6 h-[calc(100vh-100px)]">
        <div className="w-1/3 flex flex-col bg-gray-900 rounded-lg shadow-sm border border-gray-800 overflow-hidden">
          <div className="bg-gray-800 px-4 py-2 border-b border-gray-700 flex justify-between items-center">
            <h3 className="text-sm font-semibold text-gray-200">Live Agent Console</h3>
            <span className="flex items-center text-xs text-green-400">
              <span className="w-2 h-2 rounded-full bg-green-400 mr-2 animate-pulse"></span>
              {analysis.status}
            </span>
          </div>
          <div className="flex-1 p-4 overflow-y-auto font-mono text-xs text-gray-300 space-y-2">
            {logs.map((log, i) => (
              <div key={i} className={`${log.includes('[STATUS]') ? 'text-blue-400 font-bold' : ''} ${log.includes('[Skeptic]') ? 'text-purple-400' : ''}`}>
                {log}
              </div>
            ))}
            <div ref={logsEndRef} />
            {logs.length === 0 && (
              <div className="text-gray-500 italic">Waiting for agent events...</div>
            )}
          </div>
        </div>

        <div className="w-2/3 flex flex-col bg-white rounded-lg shadow-sm border border-gray-200 overflow-hidden">
          <div className="border-b border-gray-200 bg-gray-50 flex">
            {[
              { id: "executive", label: "Executive Report" },
              { id: "graph", label: "Interactive Graph" },
              { id: "code", label: "Decompiled Code" },
              { id: "triage", label: "Triage & IOCs" },
            ].map(tab => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`px-6 py-3 text-sm font-medium border-b-2 ${
                  activeTab === tab.id 
                  ? "border-blue-500 text-blue-600 bg-white" 
                  : "border-transparent text-gray-500 hover:text-gray-700 hover:border-gray-300"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex-1 overflow-y-auto p-6 bg-gray-50/50">
            {activeTab === "executive" && (
              <div className="space-y-8">
                {report ? (
                  <>
                    <section className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
                      <h2 className="text-lg font-bold text-gray-900 mb-4 flex items-center">
                        <FileText className="w-5 h-5 mr-2 text-blue-600" /> Executive Summary
                      </h2>
                      <p className="text-gray-700 whitespace-pre-wrap leading-relaxed">
                        {report.executive_summary}
                      </p>
                    </section>

                    <section className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
                      <h2 className="text-lg font-bold text-gray-900 mb-4 flex items-center">
                        <AlertTriangle className="w-5 h-5 mr-2 text-purple-600" /> Skeptic Critique (Devil's Advocate)
                      </h2>
                      <div className="bg-purple-50 p-4 rounded-md border border-purple-100 text-sm text-purple-900 font-medium">
                         <p className="mb-2"><strong>Evaluation:</strong> {report.skeptic_critique?.evaluation || report.skeptic_critique?.analysis}</p>
                         <p><strong>Benign Hypotheses Tested:</strong> {report.skeptic_critique?.benign_hypotheses_tested?.join(", ")}</p>
                      </div>
                    </section>

                    {report.knowledge_graph_snapshot?.mermaid_diagram && (
                      <section className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
                        <h2 className="text-lg font-bold text-gray-900 mb-4 flex items-center">
                          <CheckCircle className="w-5 h-5 mr-2 text-green-600" /> Execution Flow
                        </h2>
                        <MermaidDiagram chart={report.knowledge_graph_snapshot.mermaid_diagram} />
                      </section>
                    )}
                  </>
                ) : (
                  <div className="text-center text-gray-500 py-12">
                    Report is not generated yet. Wait for agents to complete.
                  </div>
                )}
              </div>
            )}

            {activeTab === "graph" && (
              <div className="h-full">
                <DualGraphViewer 
                   artifacts={analysis.artifacts || []} 
                   knowledgeNodes={analysis.knowledge_nodes || []} 
                />
              </div>
            )}

            {activeTab === "code" && (
              <div className="space-y-6">
                {analysis.knowledge_nodes?.filter((kn: any) => kn.evidence?.snippet).map((kn: any, idx: number) => (
                  <div key={idx} className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
                    <div className="bg-gray-100 px-4 py-2 border-b border-gray-200 flex justify-between items-center">
                      <span className="font-semibold text-gray-700 text-sm">{kn.node_type}: {kn.label}</span>
                      <span className="font-mono text-xs text-gray-500">{kn.evidence.address_or_offset}</span>
                    </div>
                    <div className="p-4 bg-gray-900 overflow-x-auto">
                      <pre className="text-gray-100 font-mono text-sm leading-relaxed">
                        {kn.evidence.snippet}
                      </pre>
                    </div>
                    {kn.evidence.description && (
                      <div className="bg-yellow-50 px-4 py-3 text-sm text-yellow-800 border-t border-yellow-100">
                        <strong>Analyst Note:</strong> {kn.evidence.description}
                      </div>
                    )}
                  </div>
                ))}
                {(!analysis.knowledge_nodes || analysis.knowledge_nodes.length === 0) && (
                   <div className="text-center text-gray-500 py-12">No code snippets anchored yet.</div>
                )}
              </div>
            )}

            {activeTab === "triage" && (
              <div className="space-y-6">
                {report?.indicators_of_compromise && report.indicators_of_compromise.length > 0 && (
                  <section className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
                    <h2 className="text-lg font-bold text-gray-900 mb-4">Indicators of Compromise</h2>
                    <table className="min-w-full divide-y divide-gray-200">
                      <thead>
                        <tr>
                          <th className="px-4 py-2 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase">Type</th>
                          <th className="px-4 py-2 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase">Value</th>
                          <th className="px-4 py-2 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase">Description</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-200 text-sm">
                        {report.indicators_of_compromise.map((ioc: any, i: number) => (
                          <tr key={i}>
                            <td className="px-4 py-2 text-gray-900 font-medium">{ioc.type}</td>
                            <td className="px-4 py-2 text-gray-600 font-mono break-all">{ioc.value}</td>
                            <td className="px-4 py-2 text-gray-500">{ioc.description}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </section>
                )}

                {report?.tactics_techniques && report.tactics_techniques.length > 0 && (
                   <section className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
                   <h2 className="text-lg font-bold text-gray-900 mb-4">MITRE ATT&CK Mapping</h2>
                   <ul className="space-y-3">
                     {report.tactics_techniques.map((t: any, i: number) => (
                       <li key={i} className="bg-gray-50 p-3 rounded border border-gray-200">
                         <div className="font-semibold text-gray-800">{t.tactic} / {t.technique_id}</div>
                         <div className="text-sm text-gray-600 mt-1">{t.technique_name}: {t.description}</div>
                       </li>
                     ))}
                   </ul>
                 </section>
                )}
                
                {rootArtifact?.triage_metadata && (
                  <section className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
                    <h2 className="text-lg font-bold text-gray-900 mb-4">Deterministic Triage (Raw)</h2>
                    <pre className="bg-gray-100 p-4 rounded text-xs overflow-auto max-h-96">
                      {JSON.stringify(rootArtifact.triage_metadata, null, 2)}
                    </pre>
                  </section>
                )}
              </div>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}

export default function AnalysisWorkspacePage() {
  return (
    <Suspense fallback={<div className="p-8 flex items-center justify-center"><Loader2 className="animate-spin text-gray-500 w-8 h-8" /></div>}>
      <Workspace />
    </Suspense>
  );
}