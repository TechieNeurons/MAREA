"use client";

import { useState, useMemo } from "react";
import { ReactFlow, Controls, Background, Node, Edge, MarkerType } from "@xyflow/react";
import "@xyflow/react/dist/style.css";

type ArtifactNode = {
  id: string;
  sha256: string;
  edge_type: string;
  file_type?: string;
  parent_artifact_id?: string | null;
  children?: ArtifactNode[];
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
  const [viewMode, setViewMode] = useState<"artifacts" | "knowledge">("knowledge");
  const [selectedNodeData, setSelectedNodeData] = useState<any>(null);

  const { nodes, edges } = useMemo(() => {
    const initialNodes: Node[] = [];
    const initialEdges: Edge[] = [];

    if (viewMode === "artifacts") {
      // Flatten artifact tree into nodes and parent->child edges
      const allArtifacts: ArtifactNode[] = [];
      const edgeList: { from: string; to: string; label: string }[] = [];

      const traverse = (node: ArtifactNode, parentId: string | null = null) => {
        allArtifacts.push(node);
        if (parentId) {
          edgeList.push({ from: parentId, to: node.id, label: node.edge_type || "CHILD" });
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
        initialNodes.push({
          id: String(art.id),
          position: { x: 250, y: yOffset },
          data: {
            label: `${art.edge_type || "ROOT"}\n${(art.sha256 || "").substring(0, 10)}...`,
            raw: art,
          },
          style: {
            background: index === 0 ? "#eff6ff" : "#f0fdf4",
            border: index === 0 ? "2px solid #2563eb" : "1px solid #16a34a",
            borderRadius: "8px",
            padding: "12px",
            width: 200,
            textAlign: "center",
            fontWeight: "bold",
            fontSize: "12px",
            color: "#1e293b",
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
          markerEnd: { type: MarkerType.ArrowClosed },
          style: { stroke: "#2563eb", strokeWidth: 2 },
        });
      });
    } else {
      let xOffset = 50;
      let yOffset = 50;
      const typeColors: Record<string, { bg: string; border: string }> = {
        Function: { bg: "#e0f2fe", border: "#0284c7" },
        Capability: { bg: "#ffedd5", border: "#ea580c" },
        IOC: { bg: "#fee2e2", border: "#dc2626" },
        AntiAnalysis: { bg: "#f3e8ff", border: "#9333ea" },
        CryptoRoutine: { bg: "#dcfce7", border: "#16a34a" },
        GlobalVariable: { bg: "#fef08a", border: "#ca8a04" },
      };

      knowledgeNodes.forEach((kn) => {
        const nType = kn.node_type || kn.type || "Capability";
        const theme = typeColors[nType] || { bg: "#f3f4f6", border: "#6b7280" };

        initialNodes.push({
          id: String(kn.id),
          position: { x: xOffset, y: yOffset },
          data: { label: `[${nType}]\n${kn.label}`, raw: kn },
          style: {
            background: theme.bg,
            border: `1.5px solid ${theme.border}`,
            borderRadius: "6px",
            padding: "10px",
            width: 170,
            textAlign: "center",
            fontSize: "11px",
            fontWeight: 500,
            color: "#111827",
          },
        });

        xOffset += 210;
        if (xOffset > 680) {
          xOffset = 50;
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
          markerEnd: { type: MarkerType.ArrowClosed },
          style: { stroke: "#6b7280" },
        });
      });
    }

    return { nodes: initialNodes, edges: initialEdges };
  }, [artifactTree, artifacts, knowledgeNodes, knowledgeEdges, viewMode]);

  const onNodeClick = (_: any, node: Node) => {
    setSelectedNodeData(node.data.raw);
  };

  return (
    <div className="flex flex-col md:flex-row h-[600px] border border-gray-200 rounded-lg overflow-hidden bg-white shadow-sm">
      <div className="w-full md:w-3/4 h-full relative">
        <div className="absolute top-4 left-4 z-10 bg-white rounded-md shadow-sm border border-gray-300 flex text-sm">
          <button
            onClick={() => setViewMode("artifacts")}
            className={`px-4 py-2 rounded-l-md ${
              viewMode === "artifacts"
                ? "bg-blue-50 text-blue-600 font-semibold"
                : "text-gray-600 hover:bg-gray-50"
            }`}
          >
            Artifact Lineage ({nodes.length && viewMode === "artifacts" ? nodes.length : "Tree"})
          </button>
          <button
            onClick={() => setViewMode("knowledge")}
            className={`px-4 py-2 rounded-r-md border-l border-gray-300 ${
              viewMode === "knowledge"
                ? "bg-blue-50 text-blue-600 font-semibold"
                : "text-gray-600 hover:bg-gray-50"
            }`}
          >
            Knowledge Graph ({knowledgeNodes.length} nodes)
          </button>
        </div>

        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodeClick={onNodeClick}
          fitView
          attributionPosition="bottom-right"
        >
          <Background color="#cbd5e1" gap={16} />
          <Controls />
        </ReactFlow>
      </div>

      <div className="w-full md:w-1/4 h-full border-l border-gray-200 bg-gray-50 p-4 overflow-y-auto">
        <h3 className="text-sm font-semibold text-gray-800 uppercase tracking-wider mb-4 border-b pb-2">
          Properties Panel
        </h3>
        {selectedNodeData ? (
          <div className="space-y-4">
            <div>
              <span className="block text-xs text-gray-500 font-medium uppercase">Type</span>
              <span className="text-sm font-semibold text-gray-900">
                {selectedNodeData.node_type || selectedNodeData.type || selectedNodeData.edge_type || "Unknown"}
              </span>
            </div>

            {selectedNodeData.label && (
              <div>
                <span className="block text-xs text-gray-500 font-medium uppercase">Label</span>
                <span className="text-sm text-gray-900 font-medium">{selectedNodeData.label}</span>
              </div>
            )}

            {selectedNodeData.sha256 && (
              <div>
                <span className="block text-xs text-gray-500 font-medium uppercase">SHA-256</span>
                <span className="text-xs font-mono text-gray-700 break-all bg-gray-100 p-1 rounded block">
                  {selectedNodeData.sha256}
                </span>
              </div>
            )}

            {selectedNodeData.file_type && (
              <div>
                <span className="block text-xs text-gray-500 font-medium uppercase">Format</span>
                <span className="text-xs text-gray-800">{selectedNodeData.file_type}</span>
              </div>
            )}

            {selectedNodeData.evidence && (
              <div className="mt-4 pt-4 border-t border-gray-200">
                <span className="block text-xs text-blue-600 font-bold uppercase mb-2">
                  Evidence Anchor
                </span>
                <div className="bg-white border border-gray-200 p-3 rounded text-xs space-y-2 shadow-sm">
                  <div>
                    <span className="font-semibold text-gray-700">Address/Offset:</span>{" "}
                    <code className="text-blue-700 font-mono">
                      {selectedNodeData.evidence.address_or_offset}
                    </code>
                  </div>
                  {selectedNodeData.evidence.description && (
                    <div>
                      <span className="font-semibold text-gray-700">Description:</span>{" "}
                      <span className="text-gray-800">{selectedNodeData.evidence.description}</span>
                    </div>
                  )}
                  {selectedNodeData.evidence.snippet && (
                    <div>
                      <span className="font-semibold text-gray-700 block mb-1">Snippet:</span>
                      <pre className="bg-gray-900 text-green-300 p-2 rounded overflow-auto max-h-48 text-[11px] font-mono leading-tight">
                        {selectedNodeData.evidence.snippet}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            )}

            {selectedNodeData.properties && Object.keys(selectedNodeData.properties).length > 0 && (
              <div className="mt-4 pt-4 border-t border-gray-200">
                <span className="block text-xs text-gray-500 font-medium uppercase mb-1">Metadata</span>
                <pre className="bg-white border border-gray-200 p-2 rounded text-[11px] overflow-auto max-h-40">
                  {JSON.stringify(selectedNodeData.properties, null, 2)}
                </pre>
              </div>
            )}
          </div>
        ) : (
          <div className="text-sm text-gray-500 text-center mt-12 px-2">
            Click any node in the graph to inspect its evidence anchors, properties, and relationships.
          </div>
        )}
      </div>
    </div>
  );
}
