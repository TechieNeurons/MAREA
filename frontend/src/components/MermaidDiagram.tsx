"use client";

import { useEffect, useRef, useState } from "react";
import mermaid from "mermaid";
import { Loader2 } from "lucide-react";

mermaid.initialize({
  startOnLoad: false,
  theme: "default",
  securityLevel: "loose",
});

interface MermaidDiagramProps {
  chart: string;
}

export default function MermaidDiagram({ chart }: MermaidDiagramProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [svg, setSvg] = useState<string>("");
  const [error, setError] = useState<string>("");
  const [isRendering, setIsRendering] = useState(false);

  useEffect(() => {
    let isMounted = true;
    const renderChart = async () => {
      if (!chart || !containerRef.current) return;
      setIsRendering(true);
      setError("");

      try {
        const id = `mermaid-svg-${Math.random().toString(36).substring(7)}`;
        // Clean markdown blocks if present
        const cleanedChart = chart.replace(/```mermaid\n?/g, "").replace(/```/g, "").trim();
        const { svg: generatedSvg } = await mermaid.render(id, cleanedChart);
        
        if (isMounted) {
          setSvg(generatedSvg);
        }
      } catch (e) {
        if (isMounted) {
          console.error("Mermaid rendering failed:", e);
          setError("Failed to render diagram.");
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

  return (
    <div className="w-full flex justify-center items-center p-4 bg-white border border-gray-200 rounded-lg shadow-sm min-h-[300px]">
      {isRendering ? (
        <div className="flex items-center text-gray-500">
          <Loader2 className="w-6 h-6 animate-spin mr-2" />
          <span>Rendering diagram...</span>
        </div>
      ) : error ? (
        <div className="text-red-500 bg-red-50 p-4 rounded-md w-full border border-red-200">
          <h3 className="font-semibold">Rendering Error</h3>
          <p className="text-sm mt-1">{error}</p>
          <pre className="mt-4 p-2 bg-white text-xs overflow-auto rounded border border-red-100 max-h-40">
            {chart}
          </pre>
        </div>
      ) : svg ? (
        <div 
          ref={containerRef}
          dangerouslySetInnerHTML={{ __html: svg }} 
          className="max-w-full overflow-auto"
        />
      ) : (
        <div className="text-gray-400">No diagram available</div>
      )}
    </div>
  );
}
