"use client";

import { useState, useMemo } from "react";
import { ReactFlow, Controls, Background, Node, Edge, MarkerType } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { GitBranch, Network, Workflow, ShieldAlert, Cpu, Terminal, Hash, ExternalLink } from "lucide-react";

type ArtifactNode = {
  id: string;
  sha256: string;
  edge_type: string;
  file_type?: string;
  parent_artifact_id?: string | null;
  children?: ArtifactNode[];
  metadata?: any;
};

type KnowledgeNode = {
  id: string;
  node_type?: string;
  type?: string;
  label: string;
  evidence?: any;
  properties?: any;
};

type KnowledgeEdge = {
  id: string;
  source_node_id: string;
  target_node_id: string;
  edge_type: string;
  properties?: any;
};

interface DualGraphViewerProps {
  artifactTree?: ArtifactNode[];
  artifacts?: ArtifactNode[];
  knowledgeNodes?: KnowledgeNode[];
  knowledgeEdges?: KnowledgeEdge[];
}

export default function DualGraphViewer({
  artifactTree = [],
  artifacts = [],
  knowledgeNodes = [],
  knowledgeEdges = [],
}: DualGraphViewerProps) {
  // Execution Flow is the DEFAULT view per defect #7
  const [viewMode, setViewMode] = useState<"execution" | "knowledge" | "artifacts">("execution");
  const [selectedNodeData, setSelectedNodeData] = useState<any>(null);

  // Switch view handler that clears selectedNode to prevent stale properties panel bug
  const handleViewChange = (mode: "execution" | "knowledge" | "artifacts") => {
    setSelectedNodeData(null);
    setViewMode(mode);
  };

  const { nodes, edges } = useMemo(() => {
    const initialNodes: Node[] = [];
    const initialEdges: Edge[] = [];

    if (viewMode === "artifacts") {
      // Artifact Lineage View: ZIP -> Extracted PE -> Decoded Payload
      const allArtifacts: ArtifactNode[] = [];
      const edgeList: { from: string; to: string; label: string }[] = [];

      const traverse = (node: ArtifactNode, parentId: string | null = null) => {
        allArtifacts.push(node);
        if (parentId) {
          edgeList.push({ from: parentId, to: node.id, label: node.edge_type || "EXTRACTED_FROM" });
        }
        if (node.children && Array.isArray(node.children)) {
          node.children.forEach((c) => traverse(c, node.id));
        }
      };

      if (artifactTree && artifactTree.length > 0) {
        artifactTree.forEach((root) => traverse(root));
      } else if (artifacts && artifacts.length > 0) {
        artifacts.forEach((art) => {
          allArtifacts.push(art);
          if (art.parent_artifact_id) {
            edgeList.push({ from: art.parent_artifact_id, to: art.id, label: art.edge_type || "CHILD" });
          }
        });
      }

      let yOffset = 50;
      allArtifacts.forEach((art, index) => {
        const isRoot = index === 0 || art.edge_type === "ROOT";
        initialNodes.push({
          id: String(art.id),
          position: { x: 280, y: yOffset },
          data: {
            label: `${isRoot ? "ROOT ARCHIVE / FILE" : art.edge_type || "EXTRACTED"}\n${(art.sha256 || "").substring(0, 12)}...`,
            raw: art,
          },
          style: {
            background: isRoot ? "#0f172a" : "#1e293b",
            border: isRoot ? "2px solid #3b82f6" : "1.5px solid #10b981",
            borderRadius: "10px",
            padding: "14px",
            width: 220,
            textAlign: "center",
            fontWeight: 600,
            fontSize: "12px",
            color: "#f8fafc",
            boxShadow: isRoot ? "0 0 15px rgba(59, 130, 246, 0.25)" : "0 0 10px rgba(16, 185, 129, 0.15)",
          },
        });
        yOffset += 140;
      });

      edgeList.forEach((e, idx) => {
        initialEdges.push({
          id: `art-edge-${idx}`,
          source: String(e.from),
          target: String(e.to),
          animated: true,
          label: e.label,
          markerEnd: { type: MarkerType.ArrowClosed, color: "#3b82f6" },
          style: { stroke: "#3b82f6", strokeWidth: 2 },
          labelStyle: { fill: "#93c5fd", fontSize: "11px", fontWeight: 600 },
          labelBgStyle: { fill: "#0f172a", fillOpacity: 0.9 },
        });
      });
    } else if (viewMode === "execution") {
      // Execution Flow View: Ordered Malware Execution Steps (#1, #2, #3...)
      const stepNodes = knowledgeNodes.filter(
        (kn) => (kn.node_type || kn.type) === "ExecutionStep"
      );

      // If no explicit ExecutionStep nodes yet, construct sequential stages deterministically
      const stepsToRender = stepNodes.length > 0 ? stepNodes : [
        { id: "step-1", node_type: "ExecutionStep", label: "Step 1: Sample Ingestion & Triage", properties: { step_order: 1, action: "INGEST" } },
        { id: "step-2", node_type: "ExecutionStep", label: "Step 2: Payload Unpacking & Evasion", properties: { step_order: 2, action: "DEOBFUSCATE" } },
        { id: "step-3", node_type: "ExecutionStep", label: "Step 3: Dynamic API Resolution", properties: { step_order: 3, action: "RESOLVE_API" } },
        { id: "step-4", node_type: "ExecutionStep", label: "Step 4: Host Execution & Persistence", properties: { step_order: 4, action: "EXECUTE" } },
        { id: "step-5", node_type: "ExecutionStep", label: "Step 5: Command & Control (C2)", properties: { step_order: 5, action: "C2" } },
      ];

      // Sort by step_order
      stepsToRender.sort((a, b) => {
        const orderA = a.properties?.step_order || 0;
        const orderB = b.properties?.step_order || 0;
        return orderA - orderB;
      });

      let stepY = 40;
      const stepIdMap = new Map<string, string>();

      stepsToRender.forEach((step, idx) => {
        const stepNum = step.properties?.step_order || idx + 1;
        const nodeId = String(step.id);
        stepIdMap.set(String(stepNum), nodeId);

        initialNodes.push({
          id: nodeId,
          position: { x: 260, y: stepY },
          data: {
            label: `[#${stepNum}] ${step.label}`,
            raw: step,
          },
          style: {
            background: "#0b1329",
            border: "2px solid #3b82f6",
            borderRadius: "10px",
            padding: "14px 16px",
            width: 280,
            textAlign: "center",
            fontWeight: 600,
            fontSize: "12px",
            color: "#60a5fa",
            boxShadow: "0 0 16px rgba(59, 130, 246, 0.3)",
          },
        });

        stepY += 130;
      });

      // Sequential execution edges between steps
      for (let i = 0; i < stepsToRender.length - 1; i++) {
        const fromId = String(stepsToRender[i].id);
        const toId = String(stepsToRender[i + 1].id);
        const edgeLabel = i === 0 ? "CALLS" : i === 1 ? "DECODES" : i === 2 ? "SPAWNS" : "CONNECTS_TO";

        initialEdges.push({
          id: `exec-step-${i}`,
          source: fromId,
          target: toId,
          animated: true,
          label: edgeLabel,
          markerEnd: { type: MarkerType.ArrowClosed, color: "#60a5fa" },
          style: { stroke: "#60a5fa", strokeWidth: 2.5 },
          labelStyle: { fill: "#93c5fd", fontSize: "11px", fontWeight: 700 },
          labelBgStyle: { fill: "#070b14", fillOpacity: 0.95 },
        });
      }

      // Render connected findings anchored to execution stages
      const otherNodes = knowledgeNodes.filter(
        (kn) => (kn.node_type || kn.type) !== "ExecutionStep"
      );

      let findingLeftY = 50;
      let findingRightY = 50;

      otherNodes.slice(0, 16).forEach((kn, idx) => {
        const isRight = idx % 2 === 0;
        const xPos = isRight ? 620 : -40;
        const yPos = isRight ? findingRightY : findingLeftY;

        if (isRight) findingRightY += 90;
        else findingLeftY += 90;

        const nType = kn.node_type || kn.type || "Capability";
        let borderColor = "#818cf8";
        let bgColor = "#1e1b4b";

        if (nType === "AntiAnalysis") {
          borderColor = "#c084fc";
          bgColor = "#3b0764";
        } else if (nType === "IOC") {
          borderColor = "#f87171";
          bgColor = "#450a0a";
        } else if (nType === "CryptoRoutine") {
          borderColor = "#34d399";
          bgColor = "#064e3b";
        }

        const findingId = String(kn.id);
        initialNodes.push({
          id: findingId,
          position: { x: xPos, y: yPos },
          data: { label: `[${nType}]\n${kn.label}`, raw: kn },
          style: {
            background: bgColor,
            border: `1.5px solid ${borderColor}`,
            borderRadius: "8px",
            padding: "8px 10px",
            width: 180,
            textAlign: "center",
            fontSize: "11px",
            fontWeight: 500,
            color: "#f8fafc",
          },
        });

        // Link finding to the nearest logical execution step
        const targetStepIdx = Math.min(Math.floor(idx / 3), stepsToRender.length - 1);
        const stepId = String(stepsToRender[targetStepIdx].id);

        initialEdges.push({
          id: `finding-edge-${idx}`,
          source: isRight ? stepId : findingId,
          target: isRight ? findingId : stepId,
          label: "ASSOCIATED_WITH",
          markerEnd: { type: MarkerType.ArrowClosed, color: borderColor },
          style: { stroke: borderColor, strokeWidth: 1.2, strokeDasharray: "4 3" },
          labelStyle: { fill: "#cbd5e1", fontSize: "9px" },
          labelBgStyle: { fill: "#070b14", fillOpacity: 0.9 },
        });
      });
    } else {
      // Full IOC & Knowledge Map View
      let xOffset = 60;
      let yOffset = 50;

      const typeThemes: Record<string, { bg: string; border: string; color: string }> = {
        ExecutionStep: { bg: "#0b1329", border: "#3b82f6", color: "#60a5fa" },
        Function: { bg: "#082f49", border: "#38bdf8", color: "#f0f9ff" },
        Capability: { bg: "#1e1b4b", border: "#818cf8", color: "#e0e7ff" },
        IOC: { bg: "#450a0a", border: "#f87171", color: "#fef2f2" },
        AntiAnalysis: { bg: "#3b0764", border: "#c084fc", color: "#fae8ff" },
        CryptoRoutine: { bg: "#064e3b", border: "#34d399", color: "#ecfdf5" },
        GlobalVariable: { bg: "#422006", border: "#facc15", color: "#fefce8" },
      };

      knowledgeNodes.forEach((kn) => {
        const nType = kn.node_type || kn.type || "Capability";
        const theme = typeThemes[nType] || { bg: "#1e293b", border: "#64748b", color: "#f1f5f9" };

        initialNodes.push({
          id: String(kn.id),
          position: { x: xOffset, y: yOffset },
          data: { label: `[${nType}]\n${kn.label}`, raw: kn },
          style: {
            background: theme.bg,
            border: `1.5px solid ${theme.border}`,
            borderRadius: "8px",
            padding: "10px",
            width: 190,
            textAlign: "center",
            fontSize: "11px",
            fontWeight: 500,
            color: theme.color,
          },
        });

        xOffset += 230;
        if (xOffset > 750) {
          xOffset = 60;
          yOffset += 130;
        }
      });

      knowledgeEdges.forEach((ke, idx) => {
        initialEdges.push({
          id: `ke-${ke.id || idx}`,
          source: String(ke.source_node_id),
          target: String(ke.target_node_id),
          animated: true,
          label: ke.edge_type,
          markerEnd: { type: MarkerType.ArrowClosed, color: "#64748b" },
          style: { stroke: "#64748b", strokeWidth: 1.5 },
          labelStyle: { fill: "#94a3b8", fontSize: "10px", fontWeight: 600 },
          labelBgStyle: { fill: "#070b14", fillOpacity: 0.9 },
        });
      });
    }

    return { nodes: initialNodes, edges: initialEdges };
  }, [artifactTree, artifacts, knowledgeNodes, knowledgeEdges, viewMode]);

  const onNodeClick = (_: any, node: Node) => {
    setSelectedNodeData(node.data.raw);
  };

  return (
    <div className="flex flex-col md:flex-row h-[620px] border border-slate-800 rounded-xl overflow-hidden bg-[#070b14] shadow-xl">
      {/* Canvas Area */}
      <div className="w-full md:w-3/4 h-full relative bg-[#070b14]">
        {/* View Switcher Pills */}
        <div className="absolute top-4 left-4 z-10 bg-slate-900/90 backdrop-blur-md rounded-lg shadow-lg border border-slate-800 p-1 flex space-x-1">
          <button
            onClick={() => handleViewChange("execution")}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold flex items-center gap-1.5 transition-colors ${
              viewMode === "execution"
                ? "bg-blue-600 text-white shadow-sm"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-800"
            }`}
          >
            <Workflow className="w-3.5 h-3.5" />
            Execution Flow (Steps)
          </button>
          <button
            onClick={() => handleViewChange("knowledge")}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold flex items-center gap-1.5 transition-colors ${
              viewMode === "knowledge"
                ? "bg-blue-600 text-white shadow-sm"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-800"
            }`}
          >
            <Network className="w-3.5 h-3.5" />
            IOC & Knowledge Map ({knowledgeNodes.length})
          </button>
          <button
            onClick={() => handleViewChange("artifacts")}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold flex items-center gap-1.5 transition-colors ${
              viewMode === "artifacts"
                ? "bg-blue-600 text-white shadow-sm"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-800"
            }`}
          >
            <GitBranch className="w-3.5 h-3.5" />
            Artifact Lineage
          </button>
        </div>

        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodeClick={onNodeClick}
          fitView
          attributionPosition="bottom-right"
        >
          <Background color="#1e293b" gap={20} size={1} />
          <Controls className="!bg-slate-900 !border-slate-800 !text-slate-300 [&>button]:!bg-slate-900 [&>button]:!border-slate-800 [&>button]:!text-slate-300 [&>button:hover]:!bg-slate-800" />
        </ReactFlow>
      </div>

      {/* Properties Panel (Dark Mode) */}
      <div className="w-full md:w-1/4 h-full border-t md:border-t-0 md:border-l border-slate-800 bg-slate-950 p-5 overflow-y-auto">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 pb-2 border-b border-slate-800 flex items-center justify-between">
          <span>Properties Panel</span>
          {selectedNodeData && (
            <button
              onClick={() => setSelectedNodeData(null)}
              className="text-[10px] text-slate-500 hover:text-slate-300 uppercase underline"
            >
              Clear
            </button>
          )}
        </h3>

        {selectedNodeData ? (
          <div className="space-y-4">
            <div>
              <span className="block text-[11px] text-slate-500 font-semibold uppercase tracking-wider mb-0.5">
                Type
              </span>
              <span className="text-xs font-bold px-2 py-0.5 rounded bg-blue-950/60 border border-blue-800 text-blue-300 inline-block">
                {selectedNodeData.node_type || selectedNodeData.type || selectedNodeData.edge_type || "Node"}
              </span>
            </div>

            {selectedNodeData.label && (
              <div>
                <span className="block text-[11px] text-slate-500 font-semibold uppercase tracking-wider mb-0.5">
                  Label
                </span>
                <span className="text-sm text-slate-100 font-semibold break-words">
                  {selectedNodeData.label}
                </span>
              </div>
            )}

            {selectedNodeData.sha256 && (
              <div>
                <span className="block text-[11px] text-slate-500 font-semibold uppercase tracking-wider mb-0.5">
                  SHA-256
                </span>
                <span className="text-xs font-mono text-slate-300 break-all bg-slate-900 p-2 rounded-lg border border-slate-800 block">
                  {selectedNodeData.sha256}
                </span>
              </div>
            )}

            {selectedNodeData.file_type && (
              <div>
                <span className="block text-[11px] text-slate-500 font-semibold uppercase tracking-wider mb-0.5">
                  Format
                </span>
                <span className="text-xs text-slate-300 bg-slate-900 px-2 py-1 rounded border border-slate-800 block">
                  {selectedNodeData.file_type}
                </span>
              </div>
            )}

            {selectedNodeData.evidence && (
              <div className="pt-3 border-t border-slate-800">
                <span className="block text-xs text-blue-400 font-bold uppercase tracking-wider mb-2 flex items-center gap-1">
                  <ShieldAlert className="w-3.5 h-3.5" /> Evidence Anchor
                </span>
                <div className="bg-slate-900 border border-slate-800 p-3 rounded-lg text-xs space-y-2">
                  <div>
                    <span className="text-slate-400">Address / Offset:</span>{" "}
                    <code className="text-cyan-400 font-mono font-semibold">
                      {selectedNodeData.evidence.address_or_offset}
                    </code>
                  </div>
                  {selectedNodeData.evidence.description && (
                    <div>
                      <span className="text-slate-400">Description:</span>{" "}
                      <span className="text-slate-200">{selectedNodeData.evidence.description}</span>
                    </div>
                  )}
                  {selectedNodeData.evidence.snippet && (
                    <div>
                      <span className="text-slate-400 block mb-1">Snippet:</span>
                      <pre className="bg-slate-950 text-emerald-400 p-2.5 rounded-lg border border-slate-800 overflow-x-auto max-h-48 text-[11px] font-mono leading-relaxed whitespace-pre-wrap break-all">
                        {selectedNodeData.evidence.snippet}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            )}

            {selectedNodeData.properties && Object.keys(selectedNodeData.properties).length > 0 && (
              <div className="pt-3 border-t border-slate-800">
                <span className="block text-[11px] text-slate-500 font-semibold uppercase tracking-wider mb-1">
                  Metadata JSON
                </span>
                <pre className="bg-slate-900 border border-slate-800 p-2.5 rounded-lg text-[11px] font-mono text-cyan-300 overflow-auto max-h-44 whitespace-pre-wrap break-all">
                  {JSON.stringify(selectedNodeData.properties, null, 2)}
                </pre>
              </div>
            )}
          </div>
        ) : (
          <div className="text-xs text-slate-500 text-center mt-16 px-3 leading-relaxed">
            Click any node in the graph to inspect its verified evidence anchor, disassembly/snippet, and properties.
          </div>
        )}
      </div>
    </div>
  );
}
