"use client";

import { useEffect, useRef, useState } from "react";
import mermaid from "mermaid";
import { Loader2, AlertTriangle, Copy, Check, Code } from "lucide-react";

mermaid.initialize({
  startOnLoad: false,
  theme: "dark",
  securityLevel: "loose",
  themeVariables: {
    darkMode: true,
    background: "#0a0f1d",
    primaryColor: "#1e293b",
    primaryTextColor: "#f1f5f9",
    primaryBorderColor: "#3b82f6",
    lineColor: "#60a5fa",
    secondaryColor: "#0f172a",
    tertiaryColor: "#1e1b4b",
    edgeLabelBackground: "#0f172a",
  },
});

interface MermaidDiagramProps {
  chart: string;
}

export default function MermaidDiagram({ chart }: MermaidDiagramProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [svg, setSvg] = useState<string>("");
  const [error, setError] = useState<string>("");
  const [isRendering, setIsRendering] = useState(false);
  const [showRaw, setShowRaw] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let isMounted = true;
    const renderChart = async () => {
      if (!chart) return;
      setIsRendering(true);
      setError("");

      try {
        const id = `mermaid-svg-${Math.random().toString(36).substring(7)}`;
        // Clean markdown blocks if present
        let cleanedChart = chart.replace(/```mermaid\n?/gi, "").replace(/```/g, "").trim();
        if (!cleanedChart.startsWith("flowchart") && !cleanedChart.startsWith("graph")) {
          cleanedChart = `flowchart TD\n${cleanedChart}`;
        }

        const { svg: generatedSvg } = await mermaid.render(id, cleanedChart);

        if (isMounted) {
          setSvg(generatedSvg);
        }
      } catch (e: any) {
        if (isMounted) {
          console.error("Mermaid rendering failed:", e);
          setError(e?.message || "Failed to render Mermaid execution diagram.");
        }
      } finally {
        if (isMounted) {
          setIsRendering(false);
        }
      }
    };

    renderChart();

    return () => {
      isMounted = false;
    };
  }, [chart]);

  const copyChart = () => {
    navigator.clipboard.writeText(chart);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="w-full bg-slate-950 border border-slate-800 rounded-xl p-5 shadow-inner">
      <div className="flex items-center justify-between mb-4 pb-3 border-b border-slate-800/80">
        <div className="flex items-center space-x-2">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Control Flow & Execution Sequence
          </span>
        </div>
        <div className="flex items-center space-x-2">
          <button
            onClick={() => setShowRaw(!showRaw)}
            className="px-2.5 py-1 text-xs font-medium rounded-lg bg-slate-900 border border-slate-700 text-slate-300 hover:text-white hover:bg-slate-800 transition-colors flex items-center gap-1.5"
            title="Toggle raw Mermaid syntax"
          >
            <Code className="w-3.5 h-3.5" />
            {showRaw ? "Hide Syntax" : "View Syntax"}
          </button>
          <button
            onClick={copyChart}
            className="px-2.5 py-1 text-xs font-medium rounded-lg bg-slate-900 border border-slate-700 text-slate-300 hover:text-white hover:bg-slate-800 transition-colors flex items-center gap-1.5"
            title="Copy diagram code"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
      </div>

      {showRaw && (
        <pre className="mb-4 p-3 bg-slate-900 text-xs font-mono text-cyan-300 rounded-lg border border-slate-800 overflow-x-auto max-h-48">
          {chart}
        </pre>
      )}

      <div className="flex justify-center items-center min-h-[240px]">
        {isRendering ? (
          <div className="flex items-center text-slate-400 text-sm">
            <Loader2 className="w-5 h-5 animate-spin mr-2 text-blue-400" />
            <span>Rendering execution diagram...</span>
          </div>
        ) : error ? (
          <div className="w-full text-slate-200 bg-rose-950/40 p-5 rounded-lg border border-rose-900/60">
            <div className="flex items-center text-rose-400 font-semibold mb-2">
              <AlertTriangle className="w-5 h-5 mr-2 shrink-0" />
              <span>Diagram Rendering Notice</span>
            </div>
            <p className="text-xs text-rose-300 font-mono mb-3">{error}</p>
            <p className="text-xs text-slate-400 mb-2">Sequential step definition:</p>
            <pre className="p-3 bg-slate-950 text-xs font-mono text-slate-300 rounded-lg border border-slate-800 overflow-auto max-h-48">
              {chart}
            </pre>
          </div>
        ) : svg ? (
          <div
            ref={containerRef}
            dangerouslySetInnerHTML={{ __html: svg }}
            className="w-full flex justify-center overflow-x-auto [&>svg]:max-w-full [&>svg]:h-auto py-2"
          />
        ) : (
          <div className="text-slate-500 text-sm">No diagram available for this sample</div>
        )}
      </div>
    </div>
  );
}
