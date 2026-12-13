"use client";

import { useEffect, useState, useRef, Suspense } from "react";
import { useParams } from "next/navigation";
import { PlayCircle, Download, FileText, ArrowLeft, Loader2, CheckCircle, AlertTriangle, Code, ShieldAlert, Cpu } from "lucide-react";
import Link from "next/link";
import MermaidDiagram from "@/components/MermaidDiagram";
import DualGraphViewer from "@/components/DualGraphViewer";

function Workspace() {
  const params = useParams();
  const id = params?.id as string;
  const [analysis, setAnalysis] = useState<any>(null);
  const [report, setReport] = useState<any>(null);
  const [triageData, setTriageData] = useState<any>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [activeTab, setActiveTab] = useState("executive");
  const logsEndRef = useRef<HTMLDivElement>(null);
  const [isAgentsRunning, setIsAgentsRunning] = useState(false);

  useEffect(() => {
    if (!id) return;
    fetchAnalysis();
    fetchTriage();

    const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    const sse = new EventSource(`${apiUrl}/api/v1/analyses/${id}/stream`);

    sse.addEventListener("status_change", (e) => {
      const data = JSON.parse(e.data);
      setLogs((prev) => [...prev, `[STATUS] -> ${data.status}`]);
      fetchAnalysis();
      fetchTriage();
    });

    sse.addEventListener("agent_step", (e) => {
      const data = JSON.parse(e.data);
      setLogs((prev) => [...prev, `[${data.agent}] ${data.action || data.instruction || ""}`]);
    });

    sse.addEventListener("agent_output", (e) => {
      const data = JSON.parse(e.data);
      if (data.reasoning) {
        setLogs((prev) => [...prev, `[${data.agent}] Reasoning: ${data.reasoning}`]);
      } else if (data.verdict) {
        setLogs((prev) => [...prev, `[${data.agent}] Verdict: ${data.verdict} (Confidence: ${data.confidence_score})`]);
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
        } else if (
          data.status === "READY_FOR_AGENTS" ||
          data.status === "PENDING_TRIAGE" ||
          data.status === "TRIAGING"
        ) {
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

  const fetchTriage = async () => {
    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
      const res = await fetch(`${apiUrl}/api/v1/analyses/${id}/triage`);
      if (res.ok) {
        setTriageData(await res.json());
      }
    } catch (e) {
      console.error("Failed to fetch triage data", e);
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
    return (
      <div className="p-12 flex flex-col items-center justify-center space-y-4">
        <Loader2 className="animate-spin text-blue-600 w-10 h-10" />
        <span className="text-gray-500 font-medium">Loading analysis workspace...</span>
      </div>
    );
  }

  const getVerdictColor = (verdict: string) => {
    switch (verdict) {
      case "BENIGN":
        return "bg-green-100 text-green-800 border-green-300";
      case "MALICIOUS":
        return "bg-red-100 text-red-800 border-red-300";
      case "SUSPICIOUS":
        return "bg-yellow-100 text-yellow-800 border-yellow-300";
      default:
        return "bg-gray-100 text-gray-800 border-gray-300";
    }
  };

  const rootArtifact =
    analysis.artifacts?.[0] ||
    analysis.artifact_tree?.[0] ||
    triageData?.artifacts?.[0];

  const rootArtifactId = rootArtifact?.id || rootArtifact?.artifact_id || analysis.id;
  const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

  // Find primary executable artifact (PE/ELF) if root is an archive
  const findPrimaryExecutableArtifact = (): any | null => {
    const isArchive = (art: any) => {
      if (!art) return false;
      const typeStr = `${art.file_type || ""} ${art.mime_type || ""} ${art.triage_metadata?.format || ""}`.toUpperCase();
      return typeStr.includes("ZIP") || typeStr.includes("ARCHIVE") || typeStr.includes("TAR") || typeStr.includes("7Z");
    };

    const isExecutable = (art: any) => {
      if (!art) return false;
      const typeStr = `${art.file_type || ""} ${art.mime_type || ""} ${art.triage_metadata?.format || ""}`.toUpperCase();
      return typeStr.includes("PE") || typeStr.includes("ELF") || typeStr.includes("DOSEXEC") || typeStr.includes("EXECUTABLE");
    };

    const searchTree = (nodes: any[]): any | null => {
      for (const node of nodes) {
        if (isExecutable(node)) return node;
        if (node.children && node.children.length > 0) {
          const found = searchTree(node.children);
          if (found) return found;
        }
      }
      return null;
    };

    if (rootArtifact && isArchive(rootArtifact)) {
      if (analysis.artifact_tree && analysis.artifact_tree.length > 0) {
        const found = searchTree(analysis.artifact_tree);
        if (found) return found;
      }
      if (analysis.artifacts && analysis.artifacts.length > 0) {
        for (const art of analysis.artifacts) {
          if (art.id !== rootArtifact.id && isExecutable(art)) {
            return art;
          }
        }
      }
      if (triageData?.artifacts && triageData.artifacts.length > 0) {
        for (const art of triageData.artifacts) {
          if (art.artifact_id !== rootArtifactId && isExecutable(art)) {
            return art;
          }
        }
      }
    }

    return isExecutable(rootArtifact) ? rootArtifact : null;
  };

  const primaryExecArtifact = findPrimaryExecutableArtifact();
  const gzfArtifactId = primaryExecArtifact?.id || primaryExecArtifact?.artifact_id || rootArtifactId;

  // Check both direct property and snapshot for mermaid chart
  const mermaidChart =
    report?.mermaid_diagram ||
    report?.knowledge_graph_snapshot?.mermaid_diagram;

  // Extract triage format details if present
  const triageMeta = rootArtifact?.triage_metadata || {};
  const formatDetails = triageMeta.format_details || {};
  const sectionsList = formatDetails.sections || [];
  const importsList = formatDetails.imports || [];
  const yaraHits = triageMeta.yara_matches || [];
  const capaCapabilities = triageMeta.capa_capabilities || [];
  const iocs = triageMeta.iocs || {};

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Top Header */}
      <header className="bg-white border-b border-gray-200 sticky top-0 z-20 shadow-sm">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-4">
              <Link href="/" className="text-gray-400 hover:text-gray-600 transition-colors">
                <ArrowLeft className="w-5 h-5" />
              </Link>
              <div>
                <h1 className="text-xl font-bold text-gray-900 flex items-center">
                  {analysis.sample_name}
                  {analysis.verdict !== "PENDING" && (
                    <span
                      className={`ml-3 px-2.5 py-0.5 rounded-md text-sm font-semibold border ${getVerdictColor(
                        analysis.verdict
                      )}`}
                    >
                      {analysis.verdict}{" "}
                      {analysis.confidence_score !== null && analysis.confidence_score !== undefined
                        ? `(${(analysis.confidence_score * 100).toFixed(0)}%)`
                        : ""}
                    </span>
                  )}
                </h1>
                <div className="text-xs text-gray-500 font-mono mt-1 space-x-2">
                  <span>SHA-256: {analysis.sample_sha256}</span>
                  <span>|</span>
                  <span>{rootArtifact?.file_type || "Binary"}</span>
                  <span>|</span>
                  <span>{((rootArtifact?.size_bytes || 0) / 1024).toFixed(1)} KB</span>
                </div>
              </div>
            </div>

            <div className="flex items-center space-x-3">
              {analysis.status === "READY_FOR_AGENTS" && !isAgentsRunning && (
                <button
                  onClick={handleRunAgents}
                  className="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-blue-600 hover:bg-blue-700 transition-colors"
                >
                  <PlayCircle className="mr-2 -ml-1 h-4 w-4" />
                  Run Agents
                </button>
              )}
              {isAgentsRunning && (
                <span className="inline-flex items-center px-4 py-2 text-sm font-medium text-blue-700 bg-blue-50 border border-blue-200 rounded-md">
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" /> {analysis.status}...
                </span>
              )}

              {gzfArtifactId && (
                <a
                  href={`${apiUrl}/api/v1/analyses/${id}/artifacts/${gzfArtifactId}/ghidra-gzf`}
                  className="inline-flex items-center px-4 py-2 border border-gray-300 text-sm font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50 shadow-sm transition-colors"
                  title="Download fully annotated Ghidra Zip File archive"
                >
                  <Download className="mr-2 -ml-1 h-4 w-4 text-gray-600" />
                  Ghidra .gzf
                </a>
              )}

              <a
                href={`${apiUrl}/api/v1/analyses/${id}/report.pdf`}
                className="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-gray-900 hover:bg-black transition-colors"
              >
                <FileText className="mr-2 -ml-1 h-4 w-4" />
                Export PDF
              </a>
            </div>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 flex gap-6 h-[calc(100vh-90px)]">
        {/* Left Column: Live Agent Console */}
        <div className="w-1/3 flex flex-col bg-gray-900 rounded-lg shadow-sm border border-gray-800 overflow-hidden">
          <div className="bg-gray-800 px-4 py-2.5 border-b border-gray-700 flex justify-between items-center">
            <h3 className="text-sm font-semibold text-gray-200 flex items-center">
              <Cpu className="w-4 h-4 mr-2 text-blue-400" /> Live Agent Console
            </h3>
            <span className="flex items-center text-xs text-green-400 font-mono">
              <span className="w-2 h-2 rounded-full bg-green-400 mr-2 animate-pulse"></span>
              {analysis.status}
            </span>
          </div>
          <div className="flex-1 p-4 overflow-y-auto font-mono text-xs text-gray-300 space-y-2">
            {logs.map((log, i) => (
              <div
                key={i}
                className={`${
                  log.includes("[STATUS]")
                    ? "text-blue-400 font-bold"
                    : log.includes("[Skeptic]")
                    ? "text-purple-300 font-semibold"
                    : log.includes("[TransformWorker]")
                    ? "text-amber-300"
                    : log.includes("[GhidraWorker]")
                    ? "text-emerald-300"
                    : "text-gray-300"
                }`}
              >
                {log}
              </div>
            ))}
            <div ref={logsEndRef} />
            {logs.length === 0 && (
              <div className="text-gray-500 italic mt-4 text-center">
                Waiting for agent execution events...
              </div>
            )}
          </div>
        </div>

        {/* Right Column: Tabbed Workspace */}
        <div className="w-2/3 flex flex-col bg-white rounded-lg shadow-sm border border-gray-200 overflow-hidden">
          <div className="border-b border-gray-200 bg-gray-50 flex">
            {[
              { id: "executive", label: "Executive Report" },
              { id: "graph", label: "Interactive Dual-Graph" },
              { id: "code", label: "Decompiled Code & Annotations" },
              { id: "triage", label: "Triage & IOCs" },
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`px-5 py-3 text-sm font-medium border-b-2 transition-colors ${
                  activeTab === tab.id
                    ? "border-blue-600 text-blue-600 bg-white"
                    : "border-transparent text-gray-500 hover:text-gray-700 hover:border-gray-300"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex-1 overflow-y-auto p-6 bg-gray-50/50">
            {/* Tab 1: Executive Report */}
            {activeTab === "executive" && (
              <div className="space-y-6">
                {report ? (
                  <>
                    <section className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
                      <h2 className="text-base font-bold text-gray-900 mb-3 flex items-center">
                        <FileText className="w-5 h-5 mr-2 text-blue-600" /> Executive Summary
                      </h2>
                      <p className="text-gray-800 whitespace-pre-wrap leading-relaxed text-sm">
                        {report.executive_summary}
                      </p>
                    </section>

                    <section className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
                      <h2 className="text-base font-bold text-gray-900 mb-3 flex items-center">
                        <AlertTriangle className="w-5 h-5 mr-2 text-purple-600" /> Skeptic Critique (Devil's Advocate)
                      </h2>
                      <div className="bg-purple-50 p-4 rounded-md border border-purple-200 text-xs text-purple-950 font-medium space-y-2">
                        <div>
                          <strong>Evaluation:</strong>{" "}
                          {report.skeptic_critique?.evaluation || report.skeptic_critique?.analysis}
                        </div>
                        {report.skeptic_critique?.benign_hypotheses_tested && (
                          <div>
                            <strong>Benign Hypotheses Tested:</strong>
                            <ul className="list-disc list-inside mt-1 space-y-0.5">
                              {report.skeptic_critique.benign_hypotheses_tested.map((h: string, idx: number) => (
                                <li key={idx}>{h}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                        {report.skeptic_critique?.false_positive_risk && (
                          <div>
                            <strong>False Positive Risk:</strong> {report.skeptic_critique.false_positive_risk}
                          </div>
                        )}
                      </div>
                    </section>

                    {mermaidChart && (
                      <section className="bg-white p-6 rounded-lg border border-gray-200 shadow-sm">
                        <h2 className="text-base font-bold text-gray-900 mb-3 flex items-center">
                          <CheckCircle className="w-5 h-5 mr-2 text-green-600" /> Execution Flow Diagram
                        </h2>
                        <MermaidDiagram chart={mermaidChart} />
                      </section>
                    )}
                  </>
                ) : (
                  <div className="text-center text-gray-500 py-16">
                    <FileText className="w-12 h-12 mx-auto text-gray-300 mb-3" />
                    <p className="font-medium text-gray-700">Report is being generated...</p>
                    <p className="text-xs text-gray-400 mt-1">
                      Once the multi-agent loop reaches COMPLETED, the executive report will appear here.
                    </p>
                  </div>
                )}
              </div>
            )}

            {/* Tab 2: Interactive Dual-Graph */}
            {activeTab === "graph" && (
              <div className="h-full">
                <DualGraphViewer
                  artifactTree={analysis.artifact_tree || []}
                  artifacts={analysis.artifacts || triageData?.artifacts || []}
                  knowledgeNodes={analysis.knowledge_nodes || []}
                  knowledgeEdges={analysis.knowledge_edges || []}
                />
              </div>
            )}

            {/* Tab 3: Decompiled Code & Annotations */}
            {activeTab === "code" && (
              <div className="space-y-6">
                {/* Ghidra Annotations Table */}
                {analysis.ghidra_annotations && analysis.ghidra_annotations.length > 0 && (
                  <section className="bg-white p-5 rounded-lg border border-gray-200 shadow-sm">
                    <h3 className="text-sm font-bold text-gray-900 mb-3 flex items-center">
                      <Code className="w-4 h-4 mr-2 text-blue-600" /> Queued / Applied Ghidra Annotations
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="min-w-full divide-y divide-gray-200 text-xs">
                        <thead className="bg-gray-50">
                          <tr>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Type</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Address</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Target Name / Type</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Comment</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Status</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-gray-200 font-mono">
                          {analysis.ghidra_annotations.map((ann: any, idx: number) => (
                            <tr key={idx} className="hover:bg-gray-50">
                              <td className="px-3 py-2 font-semibold text-blue-700">{ann.annotation_type}</td>
                              <td className="px-3 py-2 text-gray-800">{ann.address}</td>
                              <td className="px-3 py-2 text-emerald-700 font-bold">{ann.target_name || ann.target_type || "—"}</td>
                              <td className="px-3 py-2 text-gray-600">{ann.comment_text || "—"}</td>
                              <td className="px-3 py-2">
                                <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                                  ann.status === "APPLIED" ? "bg-green-100 text-green-800" : "bg-yellow-100 text-yellow-800"
                                }`}>
                                  {ann.status}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </section>
                )}

                {/* Anchored Decompiled C Functions and Snippets */}
                {analysis.knowledge_nodes?.filter((kn: any) => kn.evidence?.snippet).map((kn: any, idx: number) => (
                  <div key={idx} className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
                    <div className="bg-gray-100 px-4 py-2 border-b border-gray-200 flex justify-between items-center">
                      <span className="font-semibold text-gray-800 text-xs flex items-center">
                        <span className="px-2 py-0.5 rounded bg-blue-100 text-blue-800 text-[10px] font-bold mr-2 uppercase">
                          {kn.node_type}
                        </span>
                        {kn.label}
                      </span>
                      <span className="font-mono text-xs text-gray-500">{kn.evidence.address_or_offset}</span>
                    </div>
                    <div className="p-4 bg-gray-900 overflow-x-auto">
                      <pre className="text-gray-100 font-mono text-xs leading-relaxed">
                        {kn.evidence.snippet}
                      </pre>
                    </div>
                    {kn.evidence.description && (
                      <div className="bg-amber-50 px-4 py-2.5 text-xs text-amber-900 border-t border-amber-100">
                        <strong>Analyst Note:</strong> {kn.evidence.description}
                      </div>
                    )}
                  </div>
                ))}

                {(!analysis.knowledge_nodes || analysis.knowledge_nodes.length === 0) && (
                  <div className="text-center text-gray-500 py-16">
                    <Code className="w-10 h-10 mx-auto text-gray-300 mb-2" />
                    <p className="font-medium">No decompiled functions anchored yet.</p>
                  </div>
                )}
              </div>
            )}

            {/* Tab 4: Triage & IOCs */}
            {activeTab === "triage" && (
              <div className="space-y-6">
                {/* IOCs Table */}
                {report?.indicators_of_compromise && report.indicators_of_compromise.length > 0 && (
                  <section className="bg-white p-5 rounded-lg border border-gray-200 shadow-sm">
                    <h3 className="text-sm font-bold text-gray-900 mb-3 flex items-center">
                      <ShieldAlert className="w-4 h-4 mr-2 text-red-600" /> Indicators of Compromise (Report)
                    </h3>
                    <table className="min-w-full divide-y divide-gray-200 text-xs">
                      <thead className="bg-gray-50">
                        <tr>
                          <th className="px-3 py-2 text-left font-medium text-gray-500">Type</th>
                          <th className="px-3 py-2 text-left font-medium text-gray-500">Value</th>
                          <th className="px-3 py-2 text-left font-medium text-gray-500">Description</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-200">
                        {report.indicators_of_compromise.map((ioc: any, i: number) => (
                          <tr key={i} className="hover:bg-gray-50">
                            <td className="px-3 py-2 text-gray-900 font-semibold">{ioc.type}</td>
                            <td className="px-3 py-2 text-red-700 font-mono break-all">{ioc.value}</td>
                            <td className="px-3 py-2 text-gray-600">{ioc.description}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </section>
                )}

                {/* PE Sections Table */}
                {sectionsList.length > 0 && (
                  <section className="bg-white p-5 rounded-lg border border-gray-200 shadow-sm">
                    <h3 className="text-sm font-bold text-gray-900 mb-3">PE Sections & Entropy</h3>
                    <div className="overflow-x-auto">
                      <table className="min-w-full divide-y divide-gray-200 text-xs">
                        <thead className="bg-gray-50">
                          <tr>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Section</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Virtual Address</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Raw Offset</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Raw Size</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Entropy</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Flags</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-gray-200 font-mono">
                          {sectionsList.map((sec: any, idx: number) => (
                            <tr key={idx} className="hover:bg-gray-50">
                              <td className="px-3 py-2 font-bold text-gray-800">{sec.name}</td>
                              <td className="px-3 py-2 text-gray-600">{sec.virtual_address}</td>
                              <td className="px-3 py-2 text-gray-600">{sec.raw_offset}</td>
                              <td className="px-3 py-2 text-gray-600">{sec.raw_size} B</td>
                              <td className="px-3 py-2">
                                <span className={`px-2 py-0.5 rounded font-semibold ${
                                  sec.entropy > 7.0 ? "bg-red-100 text-red-800" : sec.entropy > 6.0 ? "bg-amber-100 text-amber-800" : "bg-gray-100 text-gray-800"
                                }`}>
                                  {typeof sec.entropy === "number" ? sec.entropy.toFixed(3) : sec.entropy}
                                </span>
                              </td>
                              <td className="px-3 py-2 text-[10px]">
                                {sec.is_executable && <span className="mr-1 text-red-600 font-bold">[X]</span>}
                                {sec.is_writable && <span className="mr-1 text-amber-600 font-bold">[W]</span>}
                                {sec.is_readable && <span className="text-blue-600 font-bold">[R]</span>}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </section>
                )}

                {/* PE Imports */}
                {importsList.length > 0 && (
                  <section className="bg-white p-5 rounded-lg border border-gray-200 shadow-sm">
                    <h3 className="text-sm font-bold text-gray-900 mb-3">Deterministic Static Imports</h3>
                    <div className="space-y-3">
                      {importsList.map((imp: any, idx: number) => (
                        <div key={idx} className="border border-gray-200 rounded p-3 bg-gray-50">
                          <div className="font-mono text-xs font-bold text-blue-700 mb-1">{imp.dll}</div>
                          <div className="flex flex-wrap gap-1.5">
                            {imp.functions?.map((fn: any, fnIdx: number) => (
                              <span key={fnIdx} className="px-2 py-0.5 bg-white border border-gray-200 rounded text-[11px] font-mono text-gray-700">
                                {fn.name || `Ordinal #${fn.ordinal}`}
                              </span>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </section>
                )}

                {/* YARA & CAPA Matches */}
                {(yaraHits.length > 0 || capaCapabilities.length > 0) && (
                  <section className="bg-white p-5 rounded-lg border border-gray-200 shadow-sm">
                    <h3 className="text-sm font-bold text-gray-900 mb-3">YARA & CAPA Signatures</h3>
                    <div className="flex flex-wrap gap-2">
                      {yaraHits.map((rule: string, i: number) => (
                        <span key={i} className="px-3 py-1 bg-red-50 text-red-700 border border-red-200 rounded text-xs font-mono font-medium">
                          YARA: {rule}
                        </span>
                      ))}
                      {capaCapabilities.map((capa: any, i: number) => (
                        <span key={i} className="px-3 py-1 bg-purple-50 text-purple-700 border border-purple-200 rounded text-xs font-mono font-medium">
                          CAPA: {capa.name || capa}
                        </span>
                      ))}
                    </div>
                  </section>
                )}

                {/* Raw Triage JSON */}
                <section className="bg-white p-5 rounded-lg border border-gray-200 shadow-sm">
                  <h3 className="text-sm font-bold text-gray-900 mb-2">Full Deterministic Triage JSON</h3>
                  <pre className="bg-gray-900 text-gray-200 p-4 rounded text-xs overflow-auto max-h-80 font-mono">
                    {JSON.stringify(triageMeta, null, 2)}
                  </pre>
                </section>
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
    <Suspense
      fallback={
        <div className="p-12 flex flex-col items-center justify-center space-y-4">
          <Loader2 className="animate-spin text-blue-600 w-10 h-10" />
          <span className="text-gray-500 font-medium">Initializing workspace...</span>
        </div>
      }
    >
      <Workspace />
    </Suspense>
  );
}
