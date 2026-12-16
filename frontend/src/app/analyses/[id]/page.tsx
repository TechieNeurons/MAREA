"use client";

import { useEffect, useState, useRef, useMemo, Suspense } from "react";
import { useParams } from "next/navigation";
import {
  PlayCircle,
  Download,
  FileText,
  ArrowLeft,
  Loader2,
  CheckCircle,
  CheckCircle2,
  AlertTriangle,
  Code,
  ShieldAlert,
  ShieldCheck,
  Cpu,
  Copy,
  Check,
  Info,
  Terminal,
  Network,
  Globe,
  ChevronDown,
  ChevronRight,
  Target,
} from "lucide-react";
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
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [expandedAnchors, setExpandedAnchors] = useState<Record<string, boolean>>({});

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => {
      setCopiedKey(null);
    }, 2000);
  };

  const toggleAnchor = (key: string) => {
    setExpandedAnchors((prev) => ({ ...prev, [key]: !prev[key] }));
  };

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

    sse.addEventListener("agent_log", (e) => {
      const data = JSON.parse(e.data);
      setLogs((prev) => [...prev, `[${data.agent}] ${data.message || ""}`]);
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
        if (data.report) {
          setReport(data.report);
        }
        if (["ANALYZING", "VERIFYING", "REPORTING", "DETECTION_ENGINEERING"].includes(data.status)) {
          setIsAgentsRunning(true);
        } else {
          setIsAgentsRunning(false);
        }
      }
    } catch (err) {
      console.error("Failed to fetch analysis detail:", err);
    }
  };

  const fetchTriage = async () => {
    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
      const res = await fetch(`${apiUrl}/api/v1/analyses/${id}/triage`);
      if (res.ok) {
        const data = await res.json();
        setTriageData(data);
      }
    } catch (err) {
      console.error("Failed to fetch triage summary:", err);
    }
  };

  const handleRunAgents = async () => {
    try {
      setIsAgentsRunning(true);
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
      const res = await fetch(`${apiUrl}/api/v1/analyses/${id}/run-agents`, {
        method: "POST",
      });
      if (!res.ok) {
        const errData = await res.json();
        alert(`Failed to start multi-agent analysis: ${errData.detail || "Unknown error"}`);
        setIsAgentsRunning(false);
      }
    } catch (err) {
      console.error("Failed to trigger run-agents:", err);
      setIsAgentsRunning(false);
    }
  };

  const getVerdictColor = (verdict: string) => {
    switch (verdict) {
      case "MALICIOUS":
        return "bg-red-100 text-red-800 border-red-200";
      case "SUSPICIOUS":
        return "bg-amber-100 text-amber-800 border-amber-200";
      case "BENIGN":
        return "bg-green-100 text-green-800 border-green-200";
      case "OBFUSCATED_INDETERMINATE":
        return "bg-purple-100 text-purple-800 border-purple-200";
      default:
        return "bg-gray-100 text-gray-800 border-gray-200";
    }
  };

  const getConfidenceBadge = (conf: string) => {
    const val = (conf || "medium").toLowerCase();
    if (val === "high") {
      return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-red-100 text-red-800 border border-red-200">HIGH</span>;
    }
    if (val === "low") {
      return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-gray-100 text-gray-700 border border-gray-200">LOW</span>;
    }
    return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-amber-100 text-amber-800 border border-amber-200">MEDIUM</span>;
  };

  // Group tactics by MITRE tactic name
  const groupedTactics = useMemo(() => {
    if (!report?.tactics_techniques || !Array.isArray(report.tactics_techniques)) {
      return {};
    }
    const groups: Record<string, any[]> = {};
    for (const item of report.tactics_techniques) {
      const tactic = item.tactic || "General / Uncategorized";
      if (!groups[tactic]) {
        groups[tactic] = [];
      }
      groups[tactic].push(item);
    }
    return groups;
  }, [report?.tactics_techniques]);

  if (!analysis) {
    return (
      <div className="min-h-screen bg-gray-50 flex flex-col items-center justify-center p-4">
        <Loader2 className="w-8 h-8 animate-spin text-blue-600 mb-2" />
        <p className="text-gray-500 font-medium">Loading analysis workspace...</p>
      </div>
    );
  }

  const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
  const rootArtifact =
    analysis.artifact_tree?.[0] ||
    analysis.artifacts?.[0] ||
    triageData?.artifacts?.[0];
  const rootArtifactId = rootArtifact?.id || rootArtifact?.artifact_id;

  const isExecutable = (art: any) => {
    if (!art) return false;
    const mime = (art.mime_type || "").toLowerCase();
    const ftype = (art.file_type || "").toLowerCase();
    return (
      mime.includes("dosexec") ||
      mime.includes("pe") ||
      mime.includes("elf") ||
      mime.includes("x-executable") ||
      ftype.includes("pe32") ||
      ftype.includes("pe64") ||
      ftype.includes("elf") ||
      ftype.includes("executable")
    );
  };

  const findPrimaryExecutableArtifact = () => {
    if (rootArtifact && isExecutable(rootArtifact)) {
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

  const mermaidChart =
    report?.mermaid_diagram ||
    report?.knowledge_graph_snapshot?.mermaid_diagram;

  const triageMeta = rootArtifact?.triage_metadata || {};
  const formatDetails = triageMeta.format_details || {};
  const sectionsList = formatDetails.sections || [];
  const importsList = formatDetails.imports || [];
  const yaraHits = triageMeta.yara_matches || [];
  const capaCapabilities = triageMeta.capa_capabilities || [];

  const detectionRules = report?.detection_rules || {};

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

            <div className="flex items-center space-x-2">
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
                <span className="inline-flex items-center px-3 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 border border-blue-200 rounded-md">
                  <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin" /> {analysis.status}...
                </span>
              )}

              {/* Quick Rule Downloads */}
              {detectionRules?.yara?.applicable && (
                <a
                  href={`${apiUrl}/api/v1/analyses/${id}/rules/yara`}
                  download
                  className="inline-flex items-center px-3 py-1.5 border border-emerald-300 text-xs font-semibold rounded-md text-emerald-800 bg-emerald-50 hover:bg-emerald-100 shadow-sm transition-colors"
                  title="Download verified YARA rule"
                >
                  <Download className="mr-1.5 h-3.5 w-3.5 text-emerald-600" />
                  .yar
                </a>
              )}

              {detectionRules?.sigma?.applicable && (
                <a
                  href={`${apiUrl}/api/v1/analyses/${id}/rules/sigma`}
                  download
                  className="inline-flex items-center px-3 py-1.5 border border-cyan-300 text-xs font-semibold rounded-md text-cyan-800 bg-cyan-50 hover:bg-cyan-100 shadow-sm transition-colors"
                  title="Download Sigma behavioral rule"
                >
                  <Download className="mr-1.5 h-3.5 w-3.5 text-cyan-600" />
                  .yml
                </a>
              )}

              {gzfArtifactId && (
                <a
                  href={`${apiUrl}/api/v1/analyses/${id}/artifacts/${gzfArtifactId}/ghidra-gzf`}
                  className="inline-flex items-center px-3 py-1.5 border border-gray-300 text-xs font-medium rounded-md text-gray-700 bg-white hover:bg-gray-50 shadow-sm transition-colors"
                  title="Download fully annotated Ghidra Zip File archive"
                >
                  <Download className="mr-1.5 h-3.5 w-3.5 text-gray-600" />
                  Ghidra .gzf
                </a>
              )}

              <a
                href={`${apiUrl}/api/v1/analyses/${id}/report.pdf`}
                className="inline-flex items-center px-3 py-1.5 border border-transparent text-xs font-medium rounded-md shadow-sm text-white bg-gray-900 hover:bg-black transition-colors"
              >
                <FileText className="mr-1.5 h-3.5 w-3.5" />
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
                    : log.includes("[DetectionEngineer]")
                    ? "text-cyan-300 font-semibold"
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
          <div className="border-b border-gray-200 bg-gray-50 flex overflow-x-auto">
            {[
              { id: "executive", label: "Executive Report" },
              { id: "mitre", label: "MITRE ATT&CK" },
              { id: "detection", label: "IoCs & Detection" },
              { id: "graph", label: "Interactive Dual-Graph" },
              { id: "code", label: "Decompiled Code" },
              { id: "triage", label: "Deterministic Triage" },
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`px-4 py-3 text-xs sm:text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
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
                        {report.skeptic_critique?.dismissed_techniques && report.skeptic_critique.dismissed_techniques.length > 0 && (
                          <div>
                            <strong className="text-purple-900">Dismissed Benign Techniques (Compiler / CRT):</strong>
                            <ul className="list-disc list-inside mt-1 space-y-0.5 text-purple-800">
                              {report.skeptic_critique.dismissed_techniques.map((dt: string, idx: number) => (
                                <li key={idx}>{dt}</li>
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

            {/* Tab 2: Enriched MITRE ATT&CK Display */}
            {activeTab === "mitre" && (
              <div className="space-y-6">
                <div className="flex justify-between items-center bg-white p-4 rounded-lg border border-gray-200 shadow-sm">
                  <div>
                    <h2 className="text-base font-bold text-gray-900 flex items-center">
                      <Target className="w-5 h-5 mr-2 text-red-600" /> Enriched MITRE ATT&CK Mapping
                    </h2>
                    <p className="text-xs text-gray-500 mt-0.5">
                      Techniques verified by Devil&apos;s Advocate with confidence levels and concrete static evidence anchors.
                    </p>
                  </div>
                  <span className="px-3 py-1 bg-red-50 text-red-700 border border-red-200 rounded-full text-xs font-semibold">
                    {report?.tactics_techniques?.length || 0} Techniques Mapped
                  </span>
                </div>

                {Object.keys(groupedTactics).length > 0 ? (
                  Object.entries(groupedTactics).map(([tacticName, techniques]) => (
                    <section key={tacticName} className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
                      <div className="bg-gray-100 px-4 py-2.5 border-b border-gray-200 flex justify-between items-center">
                        <h3 className="text-xs font-bold text-gray-800 uppercase tracking-wide flex items-center">
                          <span className="w-2.5 h-2.5 rounded-full bg-blue-600 mr-2"></span>
                          {tacticName}
                        </h3>
                        <span className="text-[11px] font-semibold text-gray-500">
                          {techniques.length} technique{techniques.length === 1 ? "" : "s"}
                        </span>
                      </div>
                      <div className="divide-y divide-gray-200">
                        {techniques.map((item: any, idx: number) => {
                          const anchorKey = `${tacticName}-${idx}`;
                          const isExpanded = !!expandedAnchors[anchorKey];
                          const anchor = item.evidence_anchor;

                          return (
                            <div key={idx} className="p-4 hover:bg-gray-50 transition-colors">
                              <div className="flex items-start justify-between gap-4">
                                <div>
                                  <div className="flex items-center gap-2 mb-1">
                                    <span className="px-2 py-0.5 bg-blue-50 text-blue-700 border border-blue-200 rounded text-xs font-mono font-bold">
                                      {item.technique_id}
                                    </span>
                                    <h4 className="text-sm font-bold text-gray-900">{item.technique_name || item.technique_id}</h4>
                                    {getConfidenceBadge(item.confidence)}
                                  </div>
                                  <p className="text-xs text-gray-600 mt-1 leading-relaxed">{item.description}</p>
                                </div>

                                {anchor && (
                                  <button
                                    onClick={() => toggleAnchor(anchorKey)}
                                    className="shrink-0 inline-flex items-center px-2.5 py-1 border border-gray-300 text-[11px] font-mono rounded bg-white hover:bg-gray-50 text-gray-700 shadow-sm transition-colors"
                                    title="View decompiled code or byte anchor"
                                  >
                                    <Code className="w-3.5 h-3.5 mr-1 text-blue-600" />
                                    {anchor.address_or_offset || "Evidence"}
                                    {isExpanded ? (
                                      <ChevronDown className="w-3.5 h-3.5 ml-1 text-gray-400" />
                                    ) : (
                                      <ChevronRight className="w-3.5 h-3.5 ml-1 text-gray-400" />
                                    )}
                                  </button>
                                )}
                              </div>

                              {anchor && isExpanded && (
                                <div className="mt-3 p-3 bg-gray-900 rounded-md border border-gray-800 text-xs font-mono overflow-x-auto">
                                  <div className="flex justify-between items-center text-gray-400 mb-2 pb-1 border-b border-gray-800">
                                    <span>Offset: {anchor.address_or_offset}</span>
                                    {anchor.snippet && (
                                      <button
                                        onClick={() => handleCopy(anchor.snippet, `anchor-${anchorKey}`)}
                                        className="inline-flex items-center text-[10px] text-gray-300 hover:text-white"
                                      >
                                        {copiedKey === `anchor-${anchorKey}` ? (
                                          <Check className="w-3 h-3 mr-1 text-green-400" />
                                        ) : (
                                          <Copy className="w-3 h-3 mr-1 text-gray-400" />
                                        )}
                                        {copiedKey === `anchor-${anchorKey}` ? "Copied" : "Copy Snippet"}
                                      </button>
                                    )}
                                  </div>
                                  <pre className="text-emerald-400 whitespace-pre-wrap leading-relaxed text-[11px]">
                                    {anchor.snippet}
                                  </pre>
                                  {anchor.description && (
                                    <div className="mt-2 text-amber-300 text-[11px] italic">
                                      Analyst Note: {anchor.description}
                                    </div>
                                  )}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </section>
                  ))
                ) : (
                  <div className="text-center text-gray-500 py-16 bg-white rounded-lg border border-gray-200">
                    <Target className="w-10 h-10 mx-auto text-gray-300 mb-2" />
                    <p className="font-medium">No MITRE ATT&CK techniques mapped yet.</p>
                    <p className="text-xs text-gray-400 mt-1">
                      Techniques will appear here once the Reporter and Devil&apos;s Advocate complete their evaluation.
                    </p>
                  </div>
                )}
              </div>
            )}

            {/* Tab 3: Upgraded IoCs & Detection Workspace */}
            {activeTab === "detection" && (
              <div className="space-y-6">
                {/* Detection Engineering Section */}
                <div>
                  <div className="flex justify-between items-center mb-4">
                    <div>
                      <h3 className="text-sm font-bold text-gray-900 flex items-center">
                        <ShieldCheck className="w-4 h-4 mr-2 text-blue-600" /> Detection Engineering Artifacts
                      </h3>
                      <p className="text-xs text-gray-500">
                        Production detection rules generated conditionally based on verified static indicators.
                      </p>
                    </div>
                  </div>

                  <div className="space-y-4">
                    {/* YARA Card */}
                    {(() => {
                      const yaraRule = detectionRules?.yara;
                      const isApplicable = yaraRule?.applicable;
                      const isValidated = yaraRule?.validated;
                      const matchCount = yaraRule?.matched_artifacts?.length || 0;

                      return (
                        <div className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
                          <div className="bg-gray-100 px-4 py-2.5 border-b border-gray-200 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wide text-gray-800">YARA Rule</span>
                              {isApplicable ? (
                                isValidated ? (
                                  <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-100 text-emerald-800 border border-emerald-300">
                                    <CheckCircle2 className="w-3 h-3 mr-1 text-emerald-600" />
                                    Verified via yara-python ({matchCount} match{matchCount === 1 ? "" : "es"})
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-100 text-amber-800 border border-amber-300">
                                    <AlertTriangle className="w-3 h-3 mr-1 text-amber-600" />
                                    {yaraRule?.validation_error || "Unverified (0 matches)"}
                                  </span>
                                )
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-gray-200 text-gray-700">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && yaraRule?.rule && (
                              <div className="flex items-center space-x-2">
                                <button
                                  onClick={() => handleCopy(yaraRule.rule, "yara")}
                                  className="inline-flex items-center px-2.5 py-1 border border-gray-300 rounded text-xs font-medium text-gray-700 bg-white hover:bg-gray-50 shadow-sm"
                                >
                                  {copiedKey === "yara" ? (
                                    <Check className="w-3.5 h-3.5 mr-1 text-green-600" />
                                  ) : (
                                    <Copy className="w-3.5 h-3.5 mr-1 text-gray-500" />
                                  )}
                                  {copiedKey === "yara" ? "Copied" : "Copy Rule"}
                                </button>
                                <a
                                  href={`${apiUrl}/api/v1/analyses/${id}/rules/yara`}
                                  download
                                  className="inline-flex items-center px-2.5 py-1 border border-emerald-300 rounded text-xs font-medium text-emerald-800 bg-emerald-50 hover:bg-emerald-100 shadow-sm"
                                >
                                  <Download className="w-3.5 h-3.5 mr-1 text-emerald-600" />
                                  .yar
                                </a>
                              </div>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {yaraRule?.reason && (
                                  <p className="text-xs text-gray-600 font-medium">
                                    <strong>Rationale:</strong> {yaraRule.reason}
                                  </p>
                                )}
                                {yaraRule?.rule && (
                                  <pre className="p-3 bg-gray-900 text-emerald-400 font-mono text-xs rounded overflow-x-auto leading-relaxed">
                                    {yaraRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-gray-50 border border-gray-200 rounded text-xs text-gray-500 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-gray-400 shrink-0" />
                                {yaraRule?.reason || "Not applicable — no distinctive byte sequences or decoded strings identified."}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })()}

                    {/* Sigma Card */}
                    {(() => {
                      const sigmaRule = detectionRules?.sigma;
                      const isApplicable = sigmaRule?.applicable;

                      return (
                        <div className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
                          <div className="bg-gray-100 px-4 py-2.5 border-b border-gray-200 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wide text-gray-800 flex items-center">
                                <Terminal className="w-3.5 h-3.5 mr-1.5 text-cyan-600" /> Sigma Rule
                              </span>
                              {isApplicable ? (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-cyan-100 text-cyan-800 border border-cyan-200">
                                  Applicable (Host Behavioral)
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-gray-200 text-gray-700">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && sigmaRule?.rule && (
                              <div className="flex items-center space-x-2">
                                <button
                                  onClick={() => handleCopy(sigmaRule.rule, "sigma")}
                                  className="inline-flex items-center px-2.5 py-1 border border-gray-300 rounded text-xs font-medium text-gray-700 bg-white hover:bg-gray-50 shadow-sm"
                                >
                                  {copiedKey === "sigma" ? (
                                    <Check className="w-3.5 h-3.5 mr-1 text-green-600" />
                                  ) : (
                                    <Copy className="w-3.5 h-3.5 mr-1 text-gray-500" />
                                  )}
                                  {copiedKey === "sigma" ? "Copied" : "Copy Rule"}
                                </button>
                                <a
                                  href={`${apiUrl}/api/v1/analyses/${id}/rules/sigma`}
                                  download
                                  className="inline-flex items-center px-2.5 py-1 border border-cyan-300 rounded text-xs font-medium text-cyan-800 bg-cyan-50 hover:bg-cyan-100 shadow-sm"
                                >
                                  <Download className="w-3.5 h-3.5 mr-1 text-cyan-600" />
                                  .yml
                                </a>
                              </div>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {sigmaRule?.reason && (
                                  <p className="text-xs text-gray-600 font-medium">
                                    <strong>Rationale:</strong> {sigmaRule.reason}
                                  </p>
                                )}
                                {sigmaRule?.rule && (
                                  <pre className="p-3 bg-gray-900 text-cyan-300 font-mono text-xs rounded overflow-x-auto leading-relaxed">
                                    {sigmaRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-gray-50 border border-gray-200 rounded text-xs text-gray-500 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-gray-400 shrink-0" />
                                {sigmaRule?.reason || "Not applicable — no concrete host behavioral indicators (command-line, registry, persistence) uncovered."}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })()}

                    {/* EDR Queries Card */}
                    {(() => {
                      const edrRule = detectionRules?.edr;
                      const isApplicable = edrRule?.applicable;

                      return (
                        <div className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
                          <div className="bg-gray-100 px-4 py-2.5 border-b border-gray-200 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wide text-gray-800 flex items-center">
                                <Cpu className="w-3.5 h-3.5 mr-1.5 text-purple-600" /> EDR Hunting Query ({edrRule?.query_type || "KQL"})
                              </span>
                              {isApplicable ? (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-purple-100 text-purple-800 border border-purple-200">
                                  Applicable
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-gray-200 text-gray-700">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && edrRule?.rule && (
                              <button
                                onClick={() => handleCopy(edrRule.rule, "edr")}
                                className="inline-flex items-center px-2.5 py-1 border border-gray-300 rounded text-xs font-medium text-gray-700 bg-white hover:bg-gray-50 shadow-sm"
                              >
                                {copiedKey === "edr" ? (
                                  <Check className="w-3.5 h-3.5 mr-1 text-green-600" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5 mr-1 text-gray-500" />
                                )}
                                {copiedKey === "edr" ? "Copied" : "Copy Query"}
                              </button>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {edrRule?.reason && (
                                  <p className="text-xs text-gray-600 font-medium">
                                    <strong>Rationale:</strong> {edrRule.reason}
                                  </p>
                                )}
                                {edrRule?.rule && (
                                  <pre className="p-3 bg-gray-900 text-purple-300 font-mono text-xs rounded overflow-x-auto leading-relaxed">
                                    {edrRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-gray-50 border border-gray-200 rounded text-xs text-gray-500 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-gray-400 shrink-0" />
                                {edrRule?.reason || "Not applicable — no concrete host behavioral API sequences or injection chains uncovered."}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })()}

                    {/* Suricata IDS Card */}
                    {(() => {
                      const suricataRule = detectionRules?.suricata;
                      const isApplicable = suricataRule?.applicable;

                      return (
                        <div className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
                          <div className="bg-gray-100 px-4 py-2.5 border-b border-gray-200 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wide text-gray-800 flex items-center">
                                <Network className="w-3.5 h-3.5 mr-1.5 text-yellow-600" /> Suricata IDS Rule
                              </span>
                              {isApplicable ? (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-yellow-100 text-yellow-800 border border-yellow-200">
                                  Applicable (Network Signature)
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-gray-200 text-gray-700">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && suricataRule?.rule && (
                              <button
                                onClick={() => handleCopy(suricataRule.rule, "suricata")}
                                className="inline-flex items-center px-2.5 py-1 border border-gray-300 rounded text-xs font-medium text-gray-700 bg-white hover:bg-gray-50 shadow-sm"
                              >
                                {copiedKey === "suricata" ? (
                                  <Check className="w-3.5 h-3.5 mr-1 text-green-600" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5 mr-1 text-gray-500" />
                                )}
                                {copiedKey === "suricata" ? "Copied" : "Copy Rule"}
                              </button>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {suricataRule?.reason && (
                                  <p className="text-xs text-gray-600 font-medium">
                                    <strong>Rationale:</strong> {suricataRule.reason}
                                  </p>
                                )}
                                {suricataRule?.rule && (
                                  <pre className="p-3 bg-gray-900 text-yellow-300 font-mono text-xs rounded overflow-x-auto leading-relaxed">
                                    {suricataRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-gray-50 border border-gray-200 rounded text-xs text-gray-500 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-gray-400 shrink-0" />
                                {suricataRule?.reason || "Not applicable — no concrete network indicators extracted during static analysis."}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })()}

                    {/* WAF Rule Card */}
                    {(() => {
                      const wafRule = detectionRules?.waf;
                      const isApplicable = wafRule?.applicable;

                      return (
                        <div className="bg-white rounded-lg border border-gray-200 shadow-sm overflow-hidden">
                          <div className="bg-gray-100 px-4 py-2.5 border-b border-gray-200 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wide text-gray-800 flex items-center">
                                <Globe className="w-3.5 h-3.5 mr-1.5 text-orange-600" /> Web Application Firewall (WAF)
                              </span>
                              {isApplicable ? (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-orange-100 text-orange-800 border border-orange-200">
                                  Applicable
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-gray-200 text-gray-700">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && wafRule?.rule && (
                              <button
                                onClick={() => handleCopy(wafRule.rule, "waf")}
                                className="inline-flex items-center px-2.5 py-1 border border-gray-300 rounded text-xs font-medium text-gray-700 bg-white hover:bg-gray-50 shadow-sm"
                              >
                                {copiedKey === "waf" ? (
                                  <Check className="w-3.5 h-3.5 mr-1 text-green-600" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5 mr-1 text-gray-500" />
                                )}
                                {copiedKey === "waf" ? "Copied" : "Copy Rule"}
                              </button>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {wafRule?.reason && (
                                  <p className="text-xs text-gray-600 font-medium">
                                    <strong>Rationale:</strong> {wafRule.reason}
                                  </p>
                                )}
                                {wafRule?.rule && (
                                  <pre className="p-3 bg-gray-900 text-orange-300 font-mono text-xs rounded overflow-x-auto leading-relaxed">
                                    {wafRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-gray-50 border border-gray-200 rounded text-xs text-gray-500 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-gray-400 shrink-0" />
                                {wafRule?.reason || "Not applicable — no concrete network indicators extracted during static analysis."}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })()}
                  </div>
                </div>

                {/* Structured IOCs Table with One-Click Copy */}
                {report?.indicators_of_compromise && report.indicators_of_compromise.length > 0 && (
                  <section className="bg-white p-5 rounded-lg border border-gray-200 shadow-sm">
                    <h3 className="text-sm font-bold text-gray-900 mb-3 flex items-center">
                      <ShieldAlert className="w-4 h-4 mr-2 text-red-600" /> Indicators of Compromise (Report)
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="min-w-full divide-y divide-gray-200 text-xs">
                        <thead className="bg-gray-50">
                          <tr>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Type</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Value</th>
                            <th className="px-3 py-2 text-left font-medium text-gray-500">Description</th>
                            <th className="px-3 py-2 text-right font-medium text-gray-500">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-gray-200">
                          {report.indicators_of_compromise.map((ioc: any, i: number) => {
                            const isCopied = copiedKey === `ioc-${i}`;
                            return (
                              <tr key={i} className="hover:bg-gray-50">
                                <td className="px-3 py-2 text-gray-900 font-semibold whitespace-nowrap">{ioc.type}</td>
                                <td className="px-3 py-2 text-red-700 font-mono break-all">{ioc.value}</td>
                                <td className="px-3 py-2 text-gray-600">{ioc.description}</td>
                                <td className="px-3 py-2 text-right">
                                  <button
                                    onClick={() => handleCopy(ioc.value, `ioc-${i}`)}
                                    className="inline-flex items-center px-2 py-1 border border-gray-200 rounded text-[11px] font-medium text-gray-600 bg-white hover:bg-gray-100 shadow-xs"
                                    title="Copy IOC value"
                                  >
                                    {isCopied ? (
                                      <Check className="w-3 h-3 text-green-600" />
                                    ) : (
                                      <Copy className="w-3 h-3 text-gray-400" />
                                    )}
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>
                )}
              </div>
            )}

            {/* Tab 4: Interactive Dual-Graph */}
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

            {/* Tab 5: Decompiled Code & Annotations */}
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
                                <span
                                  className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                                    ann.status === "APPLIED" ? "bg-green-100 text-green-800" : "bg-yellow-100 text-yellow-800"
                                  }`}
                                >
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

            {/* Tab 6: Deterministic Triage */}
            {activeTab === "triage" && (
              <div className="space-y-6">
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
                                <span
                                  className={`px-2 py-0.5 rounded font-semibold ${
                                    sec.entropy > 7.0
                                      ? "bg-red-100 text-red-800"
                                      : sec.entropy > 6.0
                                      ? "bg-amber-100 text-amber-800"
                                      : "bg-gray-100 text-gray-800"
                                  }`}
                                >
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
                              <span
                                key={fnIdx}
                                className="px-2 py-0.5 bg-white border border-gray-200 rounded text-[11px] font-mono text-gray-700"
                              >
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
                        <span
                          key={i}
                          className="px-3 py-1 bg-red-50 text-red-700 border border-red-200 rounded text-xs font-mono font-medium"
                        >
                          YARA: {rule}
                        </span>
                      ))}
                      {capaCapabilities.map((capa: any, i: number) => (
                        <span
                          key={i}
                          className="px-3 py-1 bg-purple-50 text-purple-700 border border-purple-200 rounded text-xs font-mono font-medium"
                        >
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
