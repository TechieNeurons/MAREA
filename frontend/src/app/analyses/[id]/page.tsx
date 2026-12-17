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
  Workflow,
  Layers,
  FileCode,
  Activity,
  Filter,
  Hash,
} from "lucide-react";
import Link from "next/link";
import MermaidDiagram from "@/components/MermaidDiagram";
import DualGraphViewer from "@/components/DualGraphViewer";

type AnalysisEvent = {
  id?: string;
  seq?: number;
  event_type: string;
  agent?: string;
  message?: string;
  payload?: any;
  created_at?: string;
};

type DecompiledFunction = {
  id: string;
  analysis_id: string;
  artifact_id: string;
  address: string;
  original_name: string;
  ai_name?: string | null;
  language: string;
  source_code: string;
  ai_summary?: string | null;
  inline_notes?: Array<{ line?: number; comment?: string; note?: string }>;
  importance_score: number;
  is_entry_or_main: boolean;
};

function Workspace() {
  const params = useParams();
  const id = params?.id as string;
  const [analysis, setAnalysis] = useState<any>(null);
  const [report, setReport] = useState<any>(null);
  const [triageData, setTriageData] = useState<any>(null);
  const [events, setEvents] = useState<AnalysisEvent[]>([]);
  const [eventFilter, setEventFilter] = useState<"all" | "tools" | "errors">("all");
  const [expandedEvents, setExpandedEvents] = useState<Record<number, boolean>>({});
  const [activeTab, setActiveTab] = useState("executive");
  const [selectedTriageArtifactIndex, setSelectedTriageArtifactIndex] = useState<number>(0);
  const [selectedFunctionId, setSelectedFunctionId] = useState<string | null>(null);
  const [showRawTriageJson, setShowRawTriageJson] = useState(false);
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

  const toggleEventExpanded = (seq: number) => {
    setExpandedEvents((prev) => ({ ...prev, [seq]: !prev[seq] }));
  };

  useEffect(() => {
    if (!id) return;
    fetchAnalysis();
    fetchTriage();
    fetchEvents();

    const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
    const sse = new EventSource(`${apiUrl}/api/v1/analyses/${id}/stream`);

    const handleSseEvent = (eventType: string, e: any) => {
      try {
        const data = JSON.parse(e.data);
        setEvents((prev) => {
          // Deduplicate by seq if available
          if (data.seq && prev.some((ev) => ev.seq === data.seq)) {
            return prev;
          }
          return [
            ...prev,
            {
              seq: data.seq || prev.length + 1,
              event_type: eventType,
              agent: data.agent || "",
              message: data.message || data.action || data.reasoning || data.instruction || "",
              payload: data,
              created_at: new Date().toISOString(),
            },
          ];
        });

        if (eventType === "status_change") {
          fetchAnalysis();
          fetchTriage();
        }
      } catch (err) {
        console.error("SSE parse error", err);
      }
    };

    sse.addEventListener("status_change", (e) => handleSseEvent("status_change", e));
    sse.addEventListener("agent_step", (e) => handleSseEvent("agent_step", e));
    sse.addEventListener("agent_log", (e) => handleSseEvent("agent_log", e));
    sse.addEventListener("agent_output", (e) => handleSseEvent("agent_output", e));
    sse.addEventListener("tool_call", (e) => handleSseEvent("tool_call", e));
    sse.addEventListener("tool_result", (e) => handleSseEvent("tool_result", e));
    sse.addEventListener("error", (e) => handleSseEvent("error", e));

    return () => {
      sse.close();
    };
  }, [id]);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [events]);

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

        // Default selected function if not set
        if (!selectedFunctionId && data.decompiled_functions && data.decompiled_functions.length > 0) {
          const entryFunc = data.decompiled_functions.find((f: any) => f.is_entry_or_main) || data.decompiled_functions[0];
          setSelectedFunctionId(entryFunc.id);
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

  const fetchEvents = async () => {
    try {
      const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
      const res = await fetch(`${apiUrl}/api/v1/analyses/${id}/events`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data) && data.length > 0) {
          setEvents(data);
        }
      }
    } catch (err) {
      console.error("Failed to fetch persistent events history:", err);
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

  const getVerdictBadge = (verdict?: string, confidenceScore?: number | null) => {
    const v = (verdict || "PENDING").toUpperCase();
    const confStr = confidenceScore !== null && confidenceScore !== undefined ? ` (${(confidenceScore * 100).toFixed(0)}%)` : "";

    switch (v) {
      case "MALICIOUS":
        return (
          <span className="px-2.5 py-1 inline-flex text-xs font-bold rounded-md bg-rose-950/70 text-rose-300 border border-rose-800 shadow-sm whitespace-nowrap shrink-0">
            MALICIOUS{confStr}
          </span>
        );
      case "SUSPICIOUS":
        return (
          <span className="px-2.5 py-1 inline-flex text-xs font-bold rounded-md bg-amber-950/70 text-amber-300 border border-amber-800 shadow-sm whitespace-nowrap shrink-0">
            SUSPICIOUS{confStr}
          </span>
        );
      case "BENIGN":
        return (
          <span className="px-2.5 py-1 inline-flex text-xs font-bold rounded-md bg-emerald-950/70 text-emerald-300 border border-emerald-800 shadow-sm whitespace-nowrap shrink-0">
            BENIGN{confStr}
          </span>
        );
      case "OBFUSCATED_INDETERMINATE":
        return (
          <span className="px-2.5 py-1 inline-flex text-xs font-bold rounded-md bg-purple-950/70 text-purple-300 border border-purple-800 shadow-sm whitespace-nowrap shrink-0">
            OBFUSCATED{confStr}
          </span>
        );
      default:
        return (
          <span className="px-2.5 py-1 inline-flex text-xs font-bold rounded-md bg-slate-800 text-slate-400 border border-slate-700 whitespace-nowrap shrink-0">
            PENDING
          </span>
        );
    }
  };

  const getConfidenceBadge = (conf: string) => {
    const val = (conf || "medium").toLowerCase();
    if (val === "high") {
      return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-rose-950 text-rose-300 border border-rose-800">HIGH</span>;
    }
    if (val === "low") {
      return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-slate-800 text-slate-300 border border-slate-700">LOW</span>;
    }
    return <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-amber-950 text-amber-300 border border-amber-800">MEDIUM</span>;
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
      <div className="min-h-screen bg-[#070b14] flex flex-col items-center justify-center p-4 text-slate-100">
        <Loader2 className="w-8 h-8 animate-spin text-blue-500 mb-3" />
        <p className="text-slate-400 font-medium text-sm">Loading analysis workspace & dual-graph state...</p>
      </div>
    );
  }

  const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

  // Artifact resolution
  const artifactsList = analysis.artifacts || triageData?.artifacts || [];
  const rootArtifact =
    analysis.artifact_tree?.[0] ||
    artifactsList[0];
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

  // Find extracted child executable if root is archive
  const primaryExecArtifact = (() => {
    for (const art of artifactsList) {
      if (art.id !== rootArtifactId && isExecutable(art)) {
        return art;
      }
    }
    return isExecutable(rootArtifact) ? rootArtifact : null;
  })();

  const isRootArchive = anyIsArchive(rootArtifact);
  function anyIsArchive(art: any) {
    if (!art) return false;
    const t = `${art.file_type || ""} ${art.mime_type || ""}`.toUpperCase();
    return t.includes("ZIP") || t.includes("ARCHIVE") || t.includes("COMPRESSED");
  }

  const gzfArtifactId = primaryExecArtifact?.id || primaryExecArtifact?.artifact_id || rootArtifactId;

  // Selected triage artifact
  const activeTriageArtifact = artifactsList[selectedTriageArtifactIndex] || primaryExecArtifact || rootArtifact;
  const triageMeta = activeTriageArtifact?.triage_metadata || {};
  const formatDetails = triageMeta.format_details || {};
  const sectionsList = formatDetails.sections || [];
  const importsList = formatDetails.imports || [];
  const yaraHits = triageMeta.yara_matches || [];
  const capaCapabilities = triageMeta.capa_capabilities || [];
  const stringsIocs = triageMeta.strings_and_iocs || {};

  const mermaidChart =
    report?.mermaid_diagram ||
    report?.knowledge_graph_snapshot?.mermaid_diagram;

  const detectionRules = report?.detection_rules || {};

  const decompiledFunctions: DecompiledFunction[] = analysis.decompiled_functions || [];
  const selectedFunction = decompiledFunctions.find((f) => f.id === selectedFunctionId) || decompiledFunctions[0];

  // Filtered events
  const filteredEvents = events.filter((ev) => {
    if (eventFilter === "tools") {
      return (
        ev.event_type === "tool_call" ||
        ev.event_type === "tool_result" ||
        ev.payload?.tool !== undefined
      );
    }
    if (eventFilter === "errors") {
      return ev.event_type === "error" || ev.payload?.error !== undefined;
    }
    return true;
  });

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col">
      {/* Top Header Bar */}
      <header className="bg-slate-900/90 border-b border-slate-800 sticky top-0 z-30 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-3.5">
          <div className="flex items-center justify-between gap-4">
            {/* Left: Back & Truncated Filename with Hover Tooltip */}
            <div className="flex items-center space-x-3.5 min-w-0">
              <Link
                href="/"
                className="text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800 transition-colors shrink-0"
                title="Back to Dashboard"
              >
                <ArrowLeft className="w-5 h-5" />
              </Link>
              <div className="min-w-0">
                <div className="flex items-center gap-3">
                  <h1
                    className="text-lg lg:text-xl font-bold text-white truncate max-w-[280px] sm:max-w-[380px] lg:max-w-[520px]"
                    title={analysis.sample_name}
                  >
                    {analysis.sample_name}
                  </h1>
                  {getVerdictBadge(analysis.verdict, analysis.confidence_score)}
                  <span className="text-xs text-slate-400 whitespace-nowrap shrink-0 bg-slate-800 px-2 py-0.5 rounded border border-slate-700">
                    {((rootArtifact?.size_bytes || 0) / 1024).toFixed(1)} KB
                  </span>
                </div>

                {/* Subtitle / Payload Lineage info */}
                <div className="text-xs text-slate-400 font-mono mt-0.5 flex items-center gap-2 truncate">
                  {isRootArchive && primaryExecArtifact ? (
                    <span className="text-blue-400 flex items-center gap-1">
                      <span>Archive: {analysis.sample_name}</span>
                      <span>&rarr;</span>
                      <span className="text-emerald-400 font-semibold">
                        Payload: {primaryExecArtifact.storage_path?.split("/").pop() || "extracted_executable"} ({primaryExecArtifact.file_type || "PE32+"})
                      </span>
                    </span>
                  ) : (
                    <span>SHA-256: {analysis.sample_sha256} | {rootArtifact?.file_type || "Binary"}</span>
                  )}
                </div>
              </div>
            </div>

            {/* Right: Actions strictly single-line */}
            <div className="flex items-center space-x-2 whitespace-nowrap shrink-0">
              {analysis.status === "READY_FOR_AGENTS" && !isAgentsRunning && (
                <button
                  onClick={handleRunAgents}
                  className="inline-flex items-center px-3.5 py-1.5 border border-transparent text-xs font-semibold rounded-lg shadow-sm text-white bg-blue-600 hover:bg-blue-500 transition-colors"
                >
                  <PlayCircle className="mr-1.5 h-4 w-4" />
                  Run Agents
                </button>
              )}

              {isAgentsRunning && (
                <span className="inline-flex items-center px-3 py-1.5 text-xs font-medium text-blue-300 bg-blue-950/60 border border-blue-800 rounded-lg">
                  <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin" /> {analysis.status}...
                </span>
              )}

              {/* Ghidra .gzf Download Button */}
              {gzfArtifactId ? (
                <a
                  href={`${apiUrl}/api/v1/analyses/${id}/artifacts/${gzfArtifactId}/ghidra-gzf`}
                  download
                  className="inline-flex items-center px-3 py-1.5 border border-slate-700 text-xs font-semibold rounded-lg text-slate-200 bg-slate-800 hover:bg-slate-700 hover:text-white shadow-sm transition-colors"
                  title="Download Ghidra .gzf annotated project archive"
                >
                  <Download className="mr-1.5 h-3.5 w-3.5 text-cyan-400" />
                  Ghidra .gzf
                </a>
              ) : (
                <button
                  disabled
                  className="inline-flex items-center px-3 py-1.5 border border-slate-800 text-xs font-semibold rounded-lg text-slate-500 bg-slate-900 cursor-not-allowed opacity-60"
                  title="Ghidra .gzf export is generated after agent analysis completes for executable binaries"
                >
                  <Download className="mr-1.5 h-3.5 w-3.5 text-slate-500" />
                  Ghidra .gzf
                </button>
              )}

              {/* PDF Export */}
              <a
                href={`${apiUrl}/api/v1/analyses/${id}/report.pdf`}
                className="inline-flex items-center px-3.5 py-1.5 border border-slate-700 text-xs font-semibold rounded-lg shadow-sm text-white bg-slate-800 hover:bg-slate-700 transition-colors"
              >
                <FileText className="mr-1.5 h-3.5 w-3.5 text-rose-400" />
                Export PDF
              </a>
            </div>
          </div>
        </div>
      </header>

      {/* Main Workspace Split Layout */}
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-5 flex-1 flex flex-col md:flex-row gap-5 w-full">
        {/* Left Column: Persistent Live Agent Console */}
        <div className="w-full md:w-1/3 flex flex-col bg-slate-900 rounded-xl shadow-lg border border-slate-800 overflow-hidden h-[750px]">
          {/* Console Header */}
          <div className="bg-slate-950 px-4 py-3 border-b border-slate-800 flex justify-between items-center">
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center">
              <Cpu className="w-4 h-4 mr-2 text-blue-400" /> Live Agent Trace
            </h3>
            <span className="flex items-center text-xs text-emerald-400 font-mono">
              <span className={`w-2 h-2 rounded-full mr-2 ${isAgentsRunning ? "bg-emerald-400 animate-pulse" : "bg-slate-500"}`}></span>
              {analysis.status}
            </span>
          </div>

          {/* Filter Pills */}
          <div className="px-3 py-2 bg-slate-950/60 border-b border-slate-800 flex items-center justify-between text-xs">
            <div className="flex items-center gap-1.5">
              <Filter className="w-3.5 h-3.5 text-slate-500 mr-1" />
              {(["all", "tools", "errors"] as const).map((mode) => (
                <button
                  key={mode}
                  onClick={() => setEventFilter(mode)}
                  className={`px-2.5 py-0.5 rounded text-[11px] font-semibold uppercase transition-colors ${
                    eventFilter === mode
                      ? "bg-blue-600 text-white"
                      : "bg-slate-800 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {mode}
                </button>
              ))}
            </div>
            <span className="text-[11px] text-slate-500 font-mono">
              {filteredEvents.length} events
            </span>
          </div>

          {/* Events Log Stream */}
          <div className="flex-1 p-3.5 overflow-y-auto font-mono text-xs text-slate-300 space-y-2.5 bg-[#090e1a]">
            {filteredEvents.map((ev, i) => {
              const seq = ev.seq || i + 1;
              const isExpanded = !!expandedEvents[seq];
              const agentName = ev.agent || ev.payload?.agent || "";
              const hasPayload = ev.payload && Object.keys(ev.payload).length > 0;

              let typeColor = "text-slate-300";
              if (ev.event_type === "status_change") typeColor = "text-blue-400 font-bold";
              else if (agentName === "DetectionEngineer") typeColor = "text-cyan-300 font-semibold";
              else if (agentName === "Skeptic") typeColor = "text-purple-300 font-semibold";
              else if (agentName === "TransformWorker") typeColor = "text-amber-300";
              else if (agentName === "GhidraWorker") typeColor = "text-emerald-300";
              else if (agentName === "Planner") typeColor = "text-indigo-300 font-semibold";
              else if (ev.event_type === "error") typeColor = "text-rose-400 font-bold";

              return (
                <div
                  key={seq}
                  className="p-2 rounded bg-slate-900/80 border border-slate-800/80 hover:border-slate-700 transition-all text-[11px]"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex-1 leading-relaxed">
                      <span className="text-slate-500 mr-1.5 select-none font-bold">#{seq}</span>
                      {agentName && (
                        <span className={`mr-1.5 px-1.5 py-0.2 rounded text-[10px] uppercase font-bold bg-slate-800 ${typeColor}`}>
                          {agentName}
                        </span>
                      )}
                      <span className={typeColor}>{ev.message || ev.payload?.action || ev.event_type}</span>
                    </div>

                    {hasPayload && (
                      <button
                        onClick={() => toggleEventExpanded(seq)}
                        className="text-slate-500 hover:text-slate-300 p-0.5"
                        title="Toggle payload details"
                      >
                        {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                      </button>
                    )}
                  </div>

                  {hasPayload && isExpanded && (
                    <pre className="mt-2 p-2 bg-slate-950 text-slate-300 text-[10px] rounded border border-slate-800 overflow-x-auto max-h-40 whitespace-pre-wrap break-all">
                      {JSON.stringify(ev.payload, null, 2)}
                    </pre>
                  )}
                </div>
              );
            })}
            {filteredEvents.length === 0 && (
              <div className="text-slate-500 text-center py-12">
                No events recorded for filter &quot;{eventFilter}&quot;.
              </div>
            )}
            <div ref={logsEndRef} />
          </div>
        </div>

        {/* Right Column: Tabbed Workspace */}
        <div className="w-full md:w-2/3 flex flex-col bg-slate-900 rounded-xl shadow-lg border border-slate-800 overflow-hidden h-[750px]">
          {/* Navigation Tabs */}
          <div className="border-b border-slate-800 bg-slate-950 flex overflow-x-auto shrink-0">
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
                className={`px-4 py-3 text-xs sm:text-sm font-semibold border-b-2 transition-all whitespace-nowrap ${
                  activeTab === tab.id
                    ? "border-blue-500 text-blue-400 bg-slate-900"
                    : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex-1 overflow-y-auto p-5 bg-[#070b14]/50">
            {/* ========================================================================= */}
            {/* Tab 1: Executive Report */}
            {/* ========================================================================= */}
            {activeTab === "executive" && (
              <div className="space-y-5">
                {report ? (
                  <>
                    <section className="bg-slate-900 p-5 rounded-xl border border-slate-800 shadow-md">
                      <h2 className="text-sm font-bold text-slate-200 uppercase tracking-wider mb-2.5 flex items-center">
                        <FileText className="w-4 h-4 mr-2 text-blue-400" /> Executive Summary
                      </h2>
                      <p className="text-slate-200 whitespace-pre-wrap leading-relaxed text-xs sm:text-sm font-sans">
                        {report.executive_summary}
                      </p>
                    </section>

                    <section className="bg-slate-900 p-5 rounded-xl border border-slate-800 shadow-md">
                      <h2 className="text-sm font-bold text-slate-200 uppercase tracking-wider mb-2.5 flex items-center">
                        <AlertTriangle className="w-4 h-4 mr-2 text-purple-400" /> Skeptic Interrogation (Devil&apos;s Advocate)
                      </h2>
                      <div className="bg-purple-950/40 p-4 rounded-lg border border-purple-900/60 text-xs text-purple-200 space-y-2">
                        <div>
                          <strong className="text-purple-300">Evaluation:</strong>{" "}
                          {report.skeptic_critique?.evaluation || report.skeptic_critique?.analysis}
                        </div>
                        {report.skeptic_critique?.benign_hypotheses_tested && (
                          <div>
                            <strong className="text-purple-300">Benign Hypotheses Interrogated:</strong>
                            <ul className="list-disc list-inside mt-1 space-y-0.5 text-purple-200">
                              {report.skeptic_critique.benign_hypotheses_tested.map((h: string, idx: number) => (
                                <li key={idx}>{h}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                        {report.skeptic_critique?.dismissed_techniques && report.skeptic_critique.dismissed_techniques.length > 0 && (
                          <div>
                            <strong className="text-rose-400">Dismissed Benign Techniques (Compiler / CRT):</strong>
                            <ul className="list-disc list-inside mt-1 space-y-0.5 text-rose-300">
                              {report.skeptic_critique.dismissed_techniques.map((dt: string, idx: number) => (
                                <li key={idx}>{dt}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                        {report.skeptic_critique?.false_positive_risk && (
                          <div>
                            <strong className="text-purple-300">False Positive Risk:</strong> {report.skeptic_critique.false_positive_risk}
                          </div>
                        )}
                      </div>
                    </section>

                    {mermaidChart && (
                      <section className="bg-slate-900 p-5 rounded-xl border border-slate-800 shadow-md">
                        <h2 className="text-sm font-bold text-slate-200 uppercase tracking-wider mb-2.5 flex items-center">
                          <CheckCircle className="w-4 h-4 mr-2 text-emerald-400" /> Execution Flow Diagram
                        </h2>
                        <MermaidDiagram chart={mermaidChart} />
                      </section>
                    )}
                  </>
                ) : (
                  <div className="text-center text-slate-400 py-20 bg-slate-900 rounded-xl border border-slate-800">
                    <FileText className="w-12 h-12 mx-auto text-slate-600 mb-3" />
                    <p className="font-semibold text-slate-200">Analysis In Progress</p>
                    <p className="text-xs text-slate-500 mt-1">
                      Once the multi-agent loop reaches COMPLETED, the executive synthesis will appear here.
                    </p>
                  </div>
                )}
              </div>
            )}

            {/* ========================================================================= */}
            {/* Tab 2: Enriched MITRE ATT&CK Display (Unchanged Features, Dark Theme) */}
            {/* ========================================================================= */}
            {activeTab === "mitre" && (
              <div className="space-y-5">
                <div className="flex justify-between items-center bg-slate-900 p-4 rounded-xl border border-slate-800 shadow-md">
                  <div>
                    <h2 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center">
                      <Target className="w-4 h-4 mr-2 text-rose-400" /> Enriched MITRE ATT&CK Mapping
                    </h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Techniques verified by Devil&apos;s Advocate with confidence levels and concrete static evidence anchors.
                    </p>
                  </div>
                  <span className="px-3 py-1 bg-rose-950/70 text-rose-300 border border-rose-800 rounded-full text-xs font-semibold">
                    {report?.tactics_techniques?.length || 0} Techniques Mapped
                  </span>
                </div>

                {Object.keys(groupedTactics).length > 0 ? (
                  Object.entries(groupedTactics).map(([tacticName, techniques]) => (
                    <section key={tacticName} className="bg-slate-900 rounded-xl border border-slate-800 shadow-md overflow-hidden">
                      <div className="bg-slate-950 px-4 py-2.5 border-b border-slate-800 flex justify-between items-center">
                        <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center">
                          <span className="w-2.5 h-2.5 rounded-full bg-blue-500 mr-2"></span>
                          {tacticName}
                        </h3>
                        <span className="text-[11px] font-semibold text-slate-400">
                          {techniques.length} technique{techniques.length === 1 ? "" : "s"}
                        </span>
                      </div>
                      <div className="divide-y divide-slate-800/80">
                        {techniques.map((item: any, idx: number) => {
                          const anchorKey = `${tacticName}-${idx}`;
                          const isExpanded = !!expandedAnchors[anchorKey];
                          const anchor = item.evidence_anchor;

                          return (
                            <div key={idx} className="p-4 hover:bg-slate-800/40 transition-colors">
                              <div className="flex items-start justify-between gap-4">
                                <div>
                                  <div className="flex items-center gap-2 mb-1">
                                    <span className="px-2 py-0.5 bg-blue-950 text-blue-300 border border-blue-800 rounded text-xs font-mono font-bold">
                                      {item.technique_id}
                                    </span>
                                    <h4 className="text-sm font-bold text-slate-100">{item.technique_name || item.technique_id}</h4>
                                    {getConfidenceBadge(item.confidence)}
                                  </div>
                                  <p className="text-xs text-slate-300 mt-1 leading-relaxed">{item.description}</p>
                                </div>

                                {anchor && (
                                  <button
                                    onClick={() => toggleAnchor(anchorKey)}
                                    className="shrink-0 inline-flex items-center px-2.5 py-1 border border-slate-700 text-[11px] font-mono rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 transition-colors"
                                    title="View decompiled code or byte anchor"
                                  >
                                    <Code className="w-3.5 h-3.5 mr-1 text-blue-400" />
                                    {anchor.address_or_offset || "Evidence"}
                                    {isExpanded ? (
                                      <ChevronDown className="w-3.5 h-3.5 ml-1 text-slate-400" />
                                    ) : (
                                      <ChevronRight className="w-3.5 h-3.5 ml-1 text-slate-400" />
                                    )}
                                  </button>
                                )}
                              </div>

                              {anchor && isExpanded && (
                                <div className="mt-3 p-3 bg-slate-950 rounded-lg border border-slate-800 text-xs font-mono overflow-x-auto">
                                  <div className="flex justify-between items-center text-slate-400 mb-2 pb-1 border-b border-slate-800">
                                    <span>Offset: {anchor.address_or_offset}</span>
                                    {anchor.snippet && (
                                      <button
                                        onClick={() => handleCopy(anchor.snippet, `anchor-${anchorKey}`)}
                                        className="inline-flex items-center text-[10px] text-slate-300 hover:text-white"
                                      >
                                        {copiedKey === `anchor-${anchorKey}` ? (
                                          <Check className="w-3 h-3 mr-1 text-emerald-400" />
                                        ) : (
                                          <Copy className="w-3 h-3 mr-1 text-slate-400" />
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
                  <div className="text-center text-slate-400 py-20 bg-slate-900 rounded-xl border border-slate-800">
                    <Target className="w-10 h-10 mx-auto text-slate-600 mb-2" />
                    <p className="font-semibold text-slate-200">No MITRE ATT&CK techniques mapped yet.</p>
                    <p className="text-xs text-slate-500 mt-1">
                      Techniques will appear here once evaluation is complete.
                    </p>
                  </div>
                )}
              </div>
            )}

            {/* ========================================================================= */}
            {/* Tab 3: IoCs & Detection Workspace (Unchanged Features, Dark Theme) */}
            {/* ========================================================================= */}
            {activeTab === "detection" && (
              <div className="space-y-5">
                <div>
                  <div className="flex justify-between items-center mb-4">
                    <div>
                      <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center">
                        <ShieldCheck className="w-4 h-4 mr-2 text-blue-400" /> Detection Engineering Artifacts
                      </h3>
                      <p className="text-xs text-slate-400">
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
                        <div className="bg-slate-900 rounded-xl border border-slate-800 shadow-md overflow-hidden">
                          <div className="bg-slate-950 px-4 py-2.5 border-b border-slate-800 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wider text-slate-300">YARA Rule</span>
                              {isApplicable ? (
                                isValidated ? (
                                  <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-950 text-emerald-300 border border-emerald-800">
                                    <CheckCircle2 className="w-3 h-3 mr-1 text-emerald-400" />
                                    Verified via yara-python ({matchCount} match{matchCount === 1 ? "" : "es"})
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-950 text-amber-300 border border-amber-800">
                                    <AlertTriangle className="w-3 h-3 mr-1 text-amber-400" />
                                    {yaraRule?.validation_error || "Unverified (0 matches)"}
                                  </span>
                                )
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-slate-800 text-slate-400">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && yaraRule?.rule && (
                              <div className="flex items-center space-x-2">
                                <button
                                  onClick={() => handleCopy(yaraRule.rule, "yara")}
                                  className="inline-flex items-center px-2.5 py-1 border border-slate-700 rounded-lg text-xs font-semibold text-slate-200 bg-slate-800 hover:bg-slate-700 shadow-sm"
                                >
                                  {copiedKey === "yara" ? (
                                    <Check className="w-3.5 h-3.5 mr-1 text-emerald-400" />
                                  ) : (
                                    <Copy className="w-3.5 h-3.5 mr-1 text-slate-400" />
                                  )}
                                  {copiedKey === "yara" ? "Copied" : "Copy Rule"}
                                </button>
                                <a
                                  href={`${apiUrl}/api/v1/analyses/${id}/rules/yara`}
                                  download
                                  className="inline-flex items-center px-2.5 py-1 border border-emerald-800 rounded-lg text-xs font-semibold text-emerald-300 bg-emerald-950 hover:bg-emerald-900 shadow-sm"
                                >
                                  <Download className="w-3.5 h-3.5 mr-1 text-emerald-400" />
                                  .yar
                                </a>
                              </div>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {yaraRule?.reason && (
                                  <p className="text-xs text-slate-300 font-medium">
                                    <strong>Rationale:</strong> {yaraRule.reason}
                                  </p>
                                )}
                                {yaraRule?.rule && (
                                  <pre className="p-3 bg-slate-950 text-emerald-400 font-mono text-xs rounded-lg border border-slate-800 overflow-x-auto leading-relaxed">
                                    {yaraRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-400 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-slate-500 shrink-0" />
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
                        <div className="bg-slate-900 rounded-xl border border-slate-800 shadow-md overflow-hidden">
                          <div className="bg-slate-950 px-4 py-2.5 border-b border-slate-800 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wider text-slate-300 flex items-center">
                                <Terminal className="w-3.5 h-3.5 mr-1.5 text-cyan-400" /> Sigma Rule
                              </span>
                              {isApplicable ? (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                                  Applicable (Host Behavioral)
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-slate-800 text-slate-400">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && sigmaRule?.rule && (
                              <div className="flex items-center space-x-2">
                                <button
                                  onClick={() => handleCopy(sigmaRule.rule, "sigma")}
                                  className="inline-flex items-center px-2.5 py-1 border border-slate-700 rounded-lg text-xs font-semibold text-slate-200 bg-slate-800 hover:bg-slate-700 shadow-sm"
                                >
                                  {copiedKey === "sigma" ? (
                                    <Check className="w-3.5 h-3.5 mr-1 text-emerald-400" />
                                  ) : (
                                    <Copy className="w-3.5 h-3.5 mr-1 text-slate-400" />
                                  )}
                                  {copiedKey === "sigma" ? "Copied" : "Copy Rule"}
                                </button>
                                <a
                                  href={`${apiUrl}/api/v1/analyses/${id}/rules/sigma`}
                                  download
                                  className="inline-flex items-center px-2.5 py-1 border border-cyan-800 rounded-lg text-xs font-semibold text-cyan-300 bg-cyan-950 hover:bg-cyan-900 shadow-sm"
                                >
                                  <Download className="w-3.5 h-3.5 mr-1 text-cyan-400" />
                                  .yml
                                </a>
                              </div>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {sigmaRule?.reason && (
                                  <p className="text-xs text-slate-300 font-medium">
                                    <strong>Rationale:</strong> {sigmaRule.reason}
                                  </p>
                                )}
                                {sigmaRule?.rule && (
                                  <pre className="p-3 bg-slate-950 text-cyan-300 font-mono text-xs rounded-lg border border-slate-800 overflow-x-auto leading-relaxed">
                                    {sigmaRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-400 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-slate-500 shrink-0" />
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
                        <div className="bg-slate-900 rounded-xl border border-slate-800 shadow-md overflow-hidden">
                          <div className="bg-slate-950 px-4 py-2.5 border-b border-slate-800 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wider text-slate-300 flex items-center">
                                <Cpu className="w-3.5 h-3.5 mr-1.5 text-purple-400" /> EDR Hunting Query ({edrRule?.query_type || "KQL"})
                              </span>
                              {isApplicable ? (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-purple-950 text-purple-300 border border-purple-800">
                                  Applicable
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-slate-800 text-slate-400">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && edrRule?.rule && (
                              <button
                                onClick={() => handleCopy(edrRule.rule, "edr")}
                                className="inline-flex items-center px-2.5 py-1 border border-slate-700 rounded-lg text-xs font-semibold text-slate-200 bg-slate-800 hover:bg-slate-700 shadow-sm"
                              >
                                {copiedKey === "edr" ? (
                                  <Check className="w-3.5 h-3.5 mr-1 text-emerald-400" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5 mr-1 text-slate-400" />
                                )}
                                {copiedKey === "edr" ? "Copied" : "Copy Query"}
                              </button>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {edrRule?.reason && (
                                  <p className="text-xs text-slate-300 font-medium">
                                    <strong>Rationale:</strong> {edrRule.reason}
                                  </p>
                                )}
                                {edrRule?.rule && (
                                  <pre className="p-3 bg-slate-950 text-purple-300 font-mono text-xs rounded-lg border border-slate-800 overflow-x-auto leading-relaxed">
                                    {edrRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-400 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-slate-500 shrink-0" />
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
                        <div className="bg-slate-900 rounded-xl border border-slate-800 shadow-md overflow-hidden">
                          <div className="bg-slate-950 px-4 py-2.5 border-b border-slate-800 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wider text-slate-300 flex items-center">
                                <Network className="w-3.5 h-3.5 mr-1.5 text-amber-400" /> Suricata IDS Rule
                              </span>
                              {isApplicable ? (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-950 text-amber-300 border border-amber-800">
                                  Applicable (Network Signature)
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-slate-800 text-slate-400">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && suricataRule?.rule && (
                              <button
                                onClick={() => handleCopy(suricataRule.rule, "suricata")}
                                className="inline-flex items-center px-2.5 py-1 border border-slate-700 rounded-lg text-xs font-semibold text-slate-200 bg-slate-800 hover:bg-slate-700 shadow-sm"
                              >
                                {copiedKey === "suricata" ? (
                                  <Check className="w-3.5 h-3.5 mr-1 text-emerald-400" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5 mr-1 text-slate-400" />
                                )}
                                {copiedKey === "suricata" ? "Copied" : "Copy Rule"}
                              </button>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {suricataRule?.reason && (
                                  <p className="text-xs text-slate-300 font-medium">
                                    <strong>Rationale:</strong> {suricataRule.reason}
                                  </p>
                                )}
                                {suricataRule?.rule && (
                                  <pre className="p-3 bg-slate-950 text-amber-300 font-mono text-xs rounded-lg border border-slate-800 overflow-x-auto leading-relaxed">
                                    {suricataRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-400 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-slate-500 shrink-0" />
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
                        <div className="bg-slate-900 rounded-xl border border-slate-800 shadow-md overflow-hidden">
                          <div className="bg-slate-950 px-4 py-2.5 border-b border-slate-800 flex justify-between items-center">
                            <div className="flex items-center space-x-2">
                              <span className="font-bold text-xs uppercase tracking-wider text-slate-300 flex items-center">
                                <Globe className="w-3.5 h-3.5 mr-1.5 text-orange-400" /> Web Application Firewall (WAF)
                              </span>
                              {isApplicable ? (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-orange-950 text-orange-300 border border-orange-800">
                                  Applicable
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-slate-800 text-slate-400">
                                  Not Applicable
                                </span>
                              )}
                            </div>

                            {isApplicable && wafRule?.rule && (
                              <button
                                onClick={() => handleCopy(wafRule.rule, "waf")}
                                className="inline-flex items-center px-2.5 py-1 border border-slate-700 rounded-lg text-xs font-semibold text-slate-200 bg-slate-800 hover:bg-slate-700 shadow-sm"
                              >
                                {copiedKey === "waf" ? (
                                  <Check className="w-3.5 h-3.5 mr-1 text-emerald-400" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5 mr-1 text-slate-400" />
                                )}
                                {copiedKey === "waf" ? "Copied" : "Copy Rule"}
                              </button>
                            )}
                          </div>

                          <div className="p-4">
                            {isApplicable ? (
                              <div className="space-y-3">
                                {wafRule?.reason && (
                                  <p className="text-xs text-slate-300 font-medium">
                                    <strong>Rationale:</strong> {wafRule.reason}
                                  </p>
                                )}
                                {wafRule?.rule && (
                                  <pre className="p-3 bg-slate-950 text-orange-300 font-mono text-xs rounded-lg border border-slate-800 overflow-x-auto leading-relaxed">
                                    {wafRule.rule}
                                  </pre>
                                )}
                              </div>
                            ) : (
                              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-400 italic flex items-center">
                                <Info className="w-4 h-4 mr-2 text-slate-500 shrink-0" />
                                {wafRule?.reason || "Not applicable — no concrete network indicators extracted during static analysis."}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })()}
                  </div>
                </div>

                {/* Structured IOCs Table */}
                {report?.indicators_of_compromise && report.indicators_of_compromise.length > 0 && (
                  <section className="bg-slate-900 p-5 rounded-xl border border-slate-800 shadow-md">
                    <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider mb-3 flex items-center">
                      <ShieldAlert className="w-4 h-4 mr-2 text-rose-400" /> Indicators of Compromise (Report)
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="min-w-full divide-y divide-slate-800 text-xs">
                        <thead className="bg-slate-950">
                          <tr>
                            <th className="px-3 py-2 text-left font-semibold text-slate-400 uppercase">Type</th>
                            <th className="px-3 py-2 text-left font-semibold text-slate-400 uppercase">Value</th>
                            <th className="px-3 py-2 text-left font-semibold text-slate-400 uppercase">Description</th>
                            <th className="px-3 py-2 text-right font-semibold text-slate-400 uppercase">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/80">
                          {report.indicators_of_compromise.map((ioc: any, i: number) => {
                            const isCopied = copiedKey === `ioc-${i}`;
                            return (
                              <tr key={i} className="hover:bg-slate-800/40">
                                <td className="px-3 py-2 text-slate-100 font-semibold whitespace-nowrap">{ioc.type}</td>
                                <td className="px-3 py-2 text-rose-400 font-mono break-all">{ioc.value}</td>
                                <td className="px-3 py-2 text-slate-300">{ioc.description}</td>
                                <td className="px-3 py-2 text-right">
                                  <button
                                    onClick={() => handleCopy(ioc.value, `ioc-${i}`)}
                                    className="p-1 hover:bg-slate-800 rounded text-slate-400 hover:text-white"
                                    title="Copy IOC value"
                                  >
                                    {isCopied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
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

            {/* ========================================================================= */}
            {/* Tab 4: Interactive Dual-Graph Viewer */}
            {/* ========================================================================= */}
            {activeTab === "graph" && (
              <div className="h-full">
                <DualGraphViewer
                  artifactTree={analysis.artifact_tree}
                  artifacts={analysis.artifacts}
                  knowledgeNodes={analysis.knowledge_nodes}
                  knowledgeEdges={analysis.knowledge_edges}
                />
              </div>
            )}

            {/* ========================================================================= */}
            {/* Tab 5: Decompiled Code & Annotations (Defect #8: Real Decompiled Functions) */}
            {/* ========================================================================= */}
            {activeTab === "code" && (
              <div className="flex flex-col md:flex-row gap-4 h-full">
                {decompiledFunctions.length > 0 ? (
                  <>
                    {/* Functions Sidebar */}
                    <div className="w-full md:w-1/3 bg-slate-900 rounded-xl border border-slate-800 overflow-hidden flex flex-col h-full">
                      <div className="p-3 bg-slate-950 border-b border-slate-800 flex justify-between items-center">
                        <span className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center">
                          <FileCode className="w-4 h-4 mr-1.5 text-blue-400" /> Decompiled Routines
                        </span>
                        <span className="text-[11px] font-mono text-slate-500">
                          {decompiledFunctions.length} function{decompiledFunctions.length === 1 ? "" : "s"}
                        </span>
                      </div>

                      <div className="flex-1 overflow-y-auto divide-y divide-slate-800/80">
                        {decompiledFunctions.map((fn) => {
                          const isSelected = selectedFunction?.id === fn.id;
                          return (
                            <button
                              key={fn.id}
                              onClick={() => setSelectedFunctionId(fn.id)}
                              className={`w-full text-left p-3 transition-colors ${
                                isSelected ? "bg-blue-950/40 border-l-4 border-blue-500" : "hover:bg-slate-800/50"
                              }`}
                            >
                              <div className="flex items-center justify-between gap-1 mb-1">
                                <span className={`text-xs font-bold truncate ${isSelected ? "text-blue-300" : "text-slate-200"}`}>
                                  {fn.ai_name || fn.original_name}
                                </span>
                                {fn.is_entry_or_main && (
                                  <span className="px-1.5 py-0.2 rounded text-[9px] font-bold uppercase bg-rose-950 text-rose-300 border border-rose-800">
                                    ENTRY
                                  </span>
                                )}
                              </div>
                              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                                <span>{fn.address}</span>
                                <span className="text-[10px] text-slate-500">score: {fn.importance_score}</span>
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Code Viewer Panel */}
                    <div className="w-full md:w-2/3 bg-slate-900 rounded-xl border border-slate-800 overflow-hidden flex flex-col h-full">
                      {selectedFunction ? (
                        <>
                          <div className="p-3 bg-slate-950 border-b border-slate-800 flex justify-between items-center">
                            <div>
                              <div className="flex items-center gap-2">
                                <h3 className="text-sm font-bold text-white">
                                  {selectedFunction.ai_name || selectedFunction.original_name}
                                </h3>
                                <span className="text-xs font-mono text-cyan-400">@{selectedFunction.address}</span>
                                <span className="px-2 py-0.2 rounded text-[10px] font-bold uppercase bg-slate-800 text-slate-300 border border-slate-700">
                                  {selectedFunction.language}
                                </span>
                              </div>
                            </div>
                            <button
                              onClick={() => handleCopy(selectedFunction.source_code, `code-${selectedFunction.id}`)}
                              className="px-2.5 py-1 text-xs font-semibold rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 flex items-center gap-1.5 transition-colors"
                            >
                              {copiedKey === `code-${selectedFunction.id}` ? (
                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                              {copiedKey === `code-${selectedFunction.id}` ? "Copied" : "Copy Code"}
                            </button>
                          </div>

                          {/* Technical Summary Box */}
                          {selectedFunction.ai_summary && (
                            <div className="p-3.5 bg-blue-950/30 border-b border-slate-800 text-xs text-blue-200 leading-relaxed">
                              <span className="font-bold text-blue-300 uppercase tracking-wider text-[10px] block mb-0.5">
                                AI Reverse-Engineering Analysis:
                              </span>
                              {selectedFunction.ai_summary}
                            </div>
                          )}

                          {/* Code Block with Line Numbers */}
                          <div className="flex-1 p-4 overflow-auto bg-[#070b14] font-mono text-xs leading-relaxed text-slate-200">
                            <pre className="whitespace-pre">
                              {selectedFunction.source_code}
                            </pre>
                          </div>
                        </>
                      ) : (
                        <div className="p-8 text-center text-slate-500">Select a function from the sidebar</div>
                      )}
                    </div>
                  </>
                ) : (
                  <div className="text-center text-slate-400 py-20 bg-slate-900 rounded-xl border border-slate-800 w-full">
                    <FileCode className="w-12 h-12 mx-auto text-slate-600 mb-3" />
                    <p className="font-semibold text-slate-200">No Decompiled Functions Recorded Yet</p>
                    <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto leading-relaxed">
                      Decompiled C routines or .NET assembly structure will appear here automatically as GhidraWorker runs.
                    </p>
                  </div>
                )}
              </div>
            )}

            {/* ========================================================================= */}
            {/* Tab 6: Deterministic Triage (Defect #9: Static Technical Profile Redesign) */}
            {/* ========================================================================= */}
            {activeTab === "triage" && (
              <div className="space-y-5">
                {/* Artifact Switcher Bar */}
                <div className="flex items-center justify-between bg-slate-900 p-3.5 rounded-xl border border-slate-800">
                  <div className="flex items-center space-x-2">
                    <Layers className="w-4 h-4 text-blue-400" />
                    <span className="text-xs font-bold uppercase tracking-wider text-slate-300">Target Artifact:</span>
                    <div className="flex items-center gap-1.5">
                      {artifactsList.map((art: any, idx: number) => {
                        const isSelected = selectedTriageArtifactIndex === idx;
                        const artLabel = art.storage_path?.split("/").pop() || `${art.sha256?.substring(0, 8)}...`;
                        const isChild = idx > 0 || art.edge_type !== "ROOT";

                        return (
                          <button
                            key={art.id || idx}
                            onClick={() => setSelectedTriageArtifactIndex(idx)}
                            className={`px-3 py-1 rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 ${
                              isSelected
                                ? "bg-blue-600 text-white"
                                : "bg-slate-800 text-slate-400 hover:text-slate-200 hover:bg-slate-700"
                            }`}
                          >
                            <span>#{idx} {artLabel}</span>
                            <span className="text-[10px] opacity-75">({isChild ? "Child Payload" : "Root"})</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  <span className="text-xs text-slate-400 font-mono">
                    {((activeTriageArtifact?.size_bytes || 0) / 1024).toFixed(1)} KB
                  </span>
                </div>

                {/* Technical Profile Grid */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                  {/* Card 1: File Metadata & Format */}
                  <div className="bg-slate-900 p-4.5 rounded-xl border border-slate-800 shadow-md space-y-3">
                    <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center">
                      <Hash className="w-4 h-4 mr-1.5 text-blue-400" /> File Hashes & Format
                    </h3>
                    <div className="space-y-2 text-xs">
                      <div>
                        <span className="text-slate-500 font-semibold block text-[11px]">Format / MIME</span>
                        <span className="text-slate-200 font-medium">
                          {activeTriageArtifact?.file_type || formatDetails.format || "Binary Payload"} ({activeTriageArtifact?.mime_type || "application/octet-stream"})
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-500 font-semibold block text-[11px]">SHA-256</span>
                        <code className="text-slate-300 font-mono text-[11px] break-all bg-slate-950 p-1.5 rounded block border border-slate-800">
                          {activeTriageArtifact?.sha256 || "N/A"}
                        </code>
                      </div>
                      <div>
                        <span className="text-slate-500 font-semibold block text-[11px]">MD5</span>
                        <code className="text-slate-300 font-mono text-[11px] break-all bg-slate-950 p-1.5 rounded block border border-slate-800">
                          {activeTriageArtifact?.md5 || "N/A"}
                        </code>
                      </div>
                    </div>
                  </div>

                  {/* Card 2: Shannon Entropy Analysis */}
                  <div className="bg-slate-900 p-4.5 rounded-xl border border-slate-800 shadow-md space-y-3">
                    <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center">
                      <Activity className="w-4 h-4 mr-1.5 text-purple-400" /> Entropy Analysis
                    </h3>
                    {(() => {
                      const entropyVal = triageMeta.sliding_window_entropy?.overall_entropy ?? triageMeta.overall_entropy ?? 0.0;
                      const isHighEntropy = entropyVal >= 7.2;
                      const percent = Math.min((entropyVal / 8.0) * 100, 100);

                      return (
                        <div className="space-y-3 text-xs">
                          <div className="flex justify-between items-center">
                            <span className="text-slate-400">Overall Shannon Entropy:</span>
                            <span className="font-mono font-bold text-sm text-purple-300">
                              {entropyVal.toFixed(2)} / 8.00
                            </span>
                          </div>
                          <div className="w-full bg-slate-950 rounded-full h-2.5 overflow-hidden border border-slate-800">
                            <div
                              className={`h-full rounded-full ${
                                isHighEntropy ? "bg-gradient-to-r from-purple-500 to-rose-500" : "bg-blue-500"
                              }`}
                              style={{ width: `${percent}%` }}
                            />
                          </div>
                          <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] flex items-center justify-between">
                            <span className="text-slate-400">Packaging / Packing Status:</span>
                            <span className={`font-bold ${isHighEntropy ? "text-rose-400" : "text-emerald-400"}`}>
                              {isHighEntropy ? "High Entropy (Packed / Encrypted)" : "Standard (Normal Distribution)"}
                            </span>
                          </div>
                        </div>
                      );
                    })()}
                  </div>
                </div>

                {/* PE Sections Table */}
                {sectionsList.length > 0 && (
                  <div className="bg-slate-900 rounded-xl border border-slate-800 shadow-md overflow-hidden">
                    <div className="bg-slate-950 px-4 py-3 border-b border-slate-800 flex justify-between items-center">
                      <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                        PE Sections & Permissions
                      </h3>
                      <span className="text-xs text-slate-500 font-mono">{sectionsList.length} sections</span>
                    </div>
                    <div className="overflow-x-auto">
                      <table className="min-w-full divide-y divide-slate-800 text-xs font-mono">
                        <thead className="bg-slate-950/80 text-slate-400 text-left">
                          <tr>
                            <th className="px-4 py-2">Name</th>
                            <th className="px-4 py-2">Virtual Addr</th>
                            <th className="px-4 py-2">Raw Size</th>
                            <th className="px-4 py-2">Entropy</th>
                            <th className="px-4 py-2">RWX Permissions</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60">
                          {sectionsList.map((sec: any, idx: number) => {
                            const isRWX = sec.permissions?.includes("W") && sec.permissions?.includes("X");
                            return (
                              <tr key={idx} className="hover:bg-slate-800/40">
                                <td className="px-4 py-2 font-bold text-blue-400">{sec.name}</td>
                                <td className="px-4 py-2 text-slate-300">{sec.virtual_address || sec.virtual_addr || "0x0"}</td>
                                <td className="px-4 py-2 text-slate-300">{sec.raw_size ? `${sec.raw_size} B` : "0 B"}</td>
                                <td className="px-4 py-2 text-purple-300">{sec.entropy ? sec.entropy.toFixed(2) : "0.00"}</td>
                                <td className="px-4 py-2">
                                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                    isRWX ? "bg-rose-950 text-rose-300 border border-rose-800" : "bg-slate-800 text-slate-300"
                                  }`}>
                                    {sec.permissions || "R--"}
                                  </span>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Imported DLLs & APIs */}
                {importsList.length > 0 && (
                  <div className="bg-slate-900 rounded-xl border border-slate-800 shadow-md overflow-hidden">
                    <div className="bg-slate-950 px-4 py-3 border-b border-slate-800">
                      <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                        Deterministic Imported DLLs & Key APIs
                      </h3>
                    </div>
                    <div className="p-4 space-y-3">
                      {importsList.map((imp: any, i: number) => (
                        <div key={i} className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                          <span className="text-xs font-bold text-cyan-400 font-mono block mb-2">{imp.dll}</span>
                          <div className="flex flex-wrap gap-1.5">
                            {imp.functions?.map((fn: string, fnIdx: number) => {
                              const isSuspicious = ["virtualalloc", "writeprocessmemory", "createremotethread", "loadlibrary", "getprocaddress", "regopenkey"].some((s) => fn.toLowerCase().includes(s));
                              return (
                                <span
                                  key={fnIdx}
                                  className={`px-2 py-0.5 rounded text-[11px] font-mono ${
                                    isSuspicious
                                      ? "bg-rose-950/70 text-rose-300 border border-rose-800"
                                      : "bg-slate-900 text-slate-300 border border-slate-800"
                                  }`}
                                >
                                  {fn}
                                </span>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Extracted Strings & Network IOCs */}
                <div className="bg-slate-900 p-4.5 rounded-xl border border-slate-800 shadow-md space-y-3">
                  <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center">
                    <Terminal className="w-4 h-4 mr-1.5 text-amber-400" /> Extracted Network & Static IOCs
                  </h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                    <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                      <span className="text-[11px] font-semibold text-slate-400 uppercase">Domains:</span>
                      {stringsIocs.domains?.length > 0 ? (
                        <ul className="space-y-1 font-mono text-cyan-300">
                          {stringsIocs.domains.slice(0, 10).map((d: string, idx: number) => (
                            <li key={idx} className="break-all">{d}</li>
                          ))}
                        </ul>
                      ) : (
                        <span className="text-slate-500 italic block">No external domains identified</span>
                      )}
                    </div>
                    <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                      <span className="text-[11px] font-semibold text-slate-400 uppercase">Suspicious Commands:</span>
                      {stringsIocs.suspicious_commands?.length > 0 ? (
                        <ul className="space-y-1 font-mono text-amber-300">
                          {stringsIocs.suspicious_commands.slice(0, 6).map((cmd: string, idx: number) => (
                            <li key={idx} className="break-all">{cmd}</li>
                          ))}
                        </ul>
                      ) : (
                        <span className="text-slate-500 italic block">No CLI commands identified</span>
                      )}
                    </div>
                  </div>
                </div>

                {/* Collapsible Raw JSON Accordion */}
                <div className="bg-slate-900 rounded-xl border border-slate-800 shadow-md overflow-hidden">
                  <button
                    onClick={() => setShowRawTriageJson(!showRawTriageJson)}
                    className="w-full px-4 py-3 bg-slate-950 hover:bg-slate-900/80 transition-colors flex justify-between items-center text-xs font-semibold text-slate-400 uppercase tracking-wider"
                  >
                    <span>Show Raw Triage JSON</span>
                    {showRawTriageJson ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                  </button>
                  {showRawTriageJson && (
                    <div className="p-4 bg-slate-950 border-t border-slate-800">
                      <div className="flex justify-end mb-2">
                        <button
                          onClick={() => handleCopy(JSON.stringify(triageMeta, null, 2), "raw-triage")}
                          className="px-2.5 py-1 text-xs font-semibold rounded bg-slate-800 hover:bg-slate-700 text-slate-200 flex items-center gap-1.5"
                        >
                          {copiedKey === "raw-triage" ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                          {copiedKey === "raw-triage" ? "Copied" : "Copy JSON"}
                        </button>
                      </div>
                      <pre className="text-xs font-mono text-slate-300 overflow-x-auto max-h-72 p-3 bg-[#070b14] rounded-lg border border-slate-800 whitespace-pre-wrap">
                        {JSON.stringify(triageMeta, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}

export default function AnalysisPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen bg-[#070b14] flex flex-col items-center justify-center p-4 text-slate-100">
          <Loader2 className="w-8 h-8 animate-spin text-blue-500 mb-3" />
          <p className="text-slate-400 font-medium text-sm">Loading analysis workspace...</p>
        </div>
      }
    >
      <Workspace />
    </Suspense>
  );
}

