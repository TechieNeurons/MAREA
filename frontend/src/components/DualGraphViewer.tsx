"use client";

import { useEffect, useState, useMemo } from "react";
import { ReactFlow, Controls, Background, Node, Edge, MarkerType } from "@xyflow/react";
import "@xyflow/react/dist/style.css";

type ArtifactNode = {
  id: string;
  sha256: string;
  edge_type: string;
};

type KnowledgeNode = {
  id: string;
  type: string;
  label: string;
  evidence?: any;
  properties?: any;
};

interface DualGraphViewerProps {
  artifacts: ArtifactNode[];
  knowledgeNodes: KnowledgeNode[];
}

export default function DualGraphViewer({ artifacts = [], knowledgeNodes = [] }: DualGraphViewerProps) {
  const [viewMode, setViewMode] = useState<"artifacts" | "knowledge">("knowledge");
  const [selectedNodeData, setSelectedNodeData] = useState<any>(null);

  const { nodes, edges } = useMemo(() => {
    let initialNodes: Node[] = [];
    let initialEdges: Edge[] = [];

    if (viewMode === "artifacts") {
      let yOffset = 50;
      artifacts.forEach((art, index) => {
        initialNodes.push({
          id: art.id,
          position: { x: 250, y: yOffset },
          data: { label: `${art.edge_type}\n${art.sha256.substring(0, 8)}...`, raw: art },
          style: {
            background: "#fff",
            border: "1px solid #3b82f6",
            borderRadius: "8px",
            padding: "10px",
            width: 180,
            textAlign: "center",
            fontWeight: "bold",
            fontSize: "12px",
          },
        });
        if (index > 0) {
          initialEdges.push({
            id: `e-${artifacts[index-1].id}-${art.id}`,
            source: artifacts[index-1].id,
            target: art.id,
            animated: true,
            label: art.edge_type,
            markerEnd: { type: MarkerType.ArrowClosed },
          });
        }
        yOffset += 150;
      });
    } else {
      let xOffset = 50;
      let yOffset = 50;
      const typeColors: Record<string, string> = {
        "Function": "#e0f2fe", // blue-100
        "Capability": "#ffedd5", // orange-100
        "IOC": "#fee2e2", // red-100
        "AntiAnalysis": "#f3e8ff", // purple-100
        "CryptoRoutine": "#dcfce7", // green-100
      };

      knowledgeNodes.forEach((kn, index) => {
        initialNodes.push({
          id: kn.id,
          position: { x: xOffset, y: yOffset },
          data: { label: kn.label, raw: kn },
          style: {
            background: typeColors[kn.type] || "#f3f4f6",
            border: "1px solid #9ca3af",
            borderRadius: "4px",
            padding: "10px",
            width: 150,
            textAlign: "center",
            fontSize: "11px",
          },
        });
        xOffset += 180;
        if (xOffset > 600) {
          xOffset = 50;
          yOffset += 120;
        }
      });
    }

    return { nodes: initialNodes, edges: initialEdges };
  }, [artifacts, knowledgeNodes, viewMode]);

  const onNodeClick = (_: any, node: Node) => {
    setSelectedNodeData(node.data.raw);
  };

  return (
    <div className="flex flex-col md:flex-row h-[600px] border border-gray-200 rounded-lg overflow-hidden bg-white">
      <div className="w-full md:w-3/4 h-full relative">
        <div className="absolute top-4 left-4 z-10 bg-white rounded-md shadow-sm border border-gray-300 flex text-sm">
          <button
            onClick={() => setViewMode("artifacts")}
            className={`px-4 py-2 rounded-l-md ${viewMode === "artifacts" ? "bg-blue-50 text-blue-600 font-medium" : "text-gray-600 hover:bg-gray-50"}`}
          >
            Artifact Lineage
          </button>
          <button
            onClick={() => setViewMode("knowledge")}
            className={`px-4 py-2 rounded-r-md border-l border-gray-300 ${viewMode === "knowledge" ? "bg-blue-50 text-blue-600 font-medium" : "text-gray-600 hover:bg-gray-50"}`}
          >
            Knowledge Graph
          </button>
        </div>
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodeClick={onNodeClick}
          fitView
          attributionPosition="bottom-right"
        >
          <Background color="#ccc" gap={16} />
          <Controls />
        </ReactFlow>
      </div>
      
      <div className="w-full md:w-1/4 h-full border-l border-gray-200 bg-gray-50 p-4 overflow-y-auto">
        <h3 className="text-sm font-semibold text-gray-800 uppercase tracking-wider mb-4 border-b pb-2">Properties Panel</h3>
        {selectedNodeData ? (
          <div className="space-y-4">
            <div>
              <span className="block text-xs text-gray-500 font-medium uppercase">Type</span>
              <span className="text-sm font-medium text-gray-900">{selectedNodeData.type || selectedNodeData.edge_type || "Unknown"}</span>
            </div>
            {selectedNodeData.label && (
              <div>
                <span className="block text-xs text-gray-500 font-medium uppercase">Label</span>
                <span className="text-sm text-gray-900">{selectedNodeData.label}</span>
              </div>
            )}
            {selectedNodeData.sha256 && (
              <div>
                <span className="block text-xs text-gray-500 font-medium uppercase">SHA-256</span>
                <span className="text-xs font-mono text-gray-700 break-all">{selectedNodeData.sha256}</span>
              </div>
            )}
            {selectedNodeData.evidence && (
              <div className="mt-4 pt-4 border-t border-gray-200">
                <span className="block text-xs text-gray-500 font-medium uppercase mb-2">Evidence Anchor</span>
                <div className="bg-white border border-gray-200 p-2 rounded text-xs space-y-2 shadow-sm">
                  <div><span className="font-semibold text-gray-700">Address/Offset:</span> {selectedNodeData.evidence.address_or_offset}</div>
                  {selectedNodeData.evidence.description && (
                     <div><span className="font-semibold text-gray-700">Note:</span> {selectedNodeData.evidence.description}</div>
                  )}
                  {selectedNodeData.evidence.snippet && (
                    <div>
                      <span className="font-semibold text-gray-700 block mb-1">Snippet:</span>
                      <pre className="bg-gray-800 text-gray-100 p-2 rounded overflow-auto max-h-40 text-[10px]">
                        {selectedNodeData.evidence.snippet}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="text-sm text-gray-500 text-center mt-10">
            Click a node in the graph to view its properties and evidence anchors.
          </div>
        )}
      </div>
    </div>
  );
}
