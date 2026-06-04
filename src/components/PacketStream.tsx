import React, { useState } from "react";
import { 
  Search, ShieldAlert, Cpu, Filter, Ban, 
  Trash2, Terminal, AlertTriangle, HelpCircle, 
  ChevronRight, RefreshCw, Layers 
} from "lucide-react";
import { IPacket, GeminiAnalysisReport } from "../types";

interface PacketStreamProps {
  packets: IPacket[];
  onClear: () => void;
  onBlockIp: (ip: string) => void;
  blockedIps: string[];
}

export function PacketStream({ packets, onClear, onBlockIp, blockedIps }: PacketStreamProps) {
  // Filters state
  const [searchQuery, setSearchQuery] = useState("");
  const [protocolFilter, setProtocolFilter] = useState("ALL");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [categoryFilter, setCategoryFilter] = useState("ALL");

  // Selected packet state
  const [selectedPacket, setSelectedPacket] = useState<IPacket | null>(null);
  
  // Gemini intelligence report states
  const [aiReport, setAiReport] = useState<GeminiAnalysisReport | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [apiKeyStatus, setApiKeyStatus] = useState<boolean>(true);
  const [aiLoadingMessage, setAiLoadingMessage] = useState("");

  // Get distinct categories
  const categories = ["ALL", "Normal", "DDoS SYN Flood", "SQL Injection", "Brute Force SSH", "Port Scan", "Malicious Payload"];

  // Filter packets
  const filteredPackets = packets.filter(pkt => {
    const matchesSearch = 
      pkt.srcIp.includes(searchQuery) || 
      pkt.destIp.includes(searchQuery) ||
      pkt.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      pkt.payload.toLowerCase().includes(searchQuery.toLowerCase());
    
    const matchesProtocol = protocolFilter === "ALL" || pkt.protocol === protocolFilter;
    const matchesRisk = riskFilter === "ALL" || pkt.risk === riskFilter;
    const matchesCategory = categoryFilter === "ALL" || pkt.category === categoryFilter;

    return matchesSearch && matchesProtocol && matchesRisk && matchesCategory;
  });

  // Text payload to hex translator for maximum technical realism
  const generateHexDump = (str: string) => {
    let hex = "";
    let ascii = "";
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      hex += code.toString(16).padStart(2, "0") + " ";
      ascii += (code >= 32 && code <= 126) ? str[i] : ".";
      if ((i + 1) % 8 === 0) {
        hex += "  ";
      }
    }
    return {
      hex: hex.toUpperCase().trim(),
      ascii: ascii
    };
  };

  // Trigger Gemini smart assessment
  const analyzeWithGemini = async (pkt: IPacket) => {
    setAiLoading(true);
    setAiError(null);
    setAiReport(null);
    setApiKeyStatus(true);

    const steps = [
      "Contacting security database nodes...",
      "Analyzing session logs payload & headers...",
      "Executing reverse signature regex pattern parsing...",
      "Cross-referencing telemetry heuristics...",
      "Compiling mitigation and patch rules...",
    ];

    let currentStep = 0;
    setAiLoadingMessage(steps[0]);

    const interval = setInterval(() => {
      currentStep++;
      if (currentStep < steps.length) {
        setAiLoadingMessage(steps[currentStep]);
      }
    }, 1200);

    try {
      const res = await fetch("/api/gemini/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ packet: pkt })
      });

      if (!res.ok) {
        throw new Error(`Failed to query analyzer: ${res.statusText}`);
      }

      const data = await res.json();
      setAiReport(data.report);
      setApiKeyStatus(data.apiKeyConfigured);
    } catch (err: any) {
      console.error(err);
      setAiError(err.message || "Threat database timed out, please check your connection.");
    } finally {
      clearInterval(interval);
      setAiLoading(false);
    }
  };

  const currentHex = selectedPacket ? generateHexDump(selectedPacket.payload) : null;

  return (
    <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
      
      {/* PACKET STREAM PANEL */}
      <div id="p-stream-panel" className="xl:col-span-2 p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm min-h-[500px]">
        {/* Panel Header */}
        <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 pb-4 border-b border-slate-800">
          <div>
            <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-indigo-500 animate-ping"></span>
              Live Pipeline Stream
            </h3>
            <span className="text-xs text-slate-400">Inspecting packets traversing local virtual bridges</span>
          </div>
          <div className="flex items-center gap-2">
            <button 
              onClick={onClear}
              className="text-xs flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 font-medium transition cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Flush Logs
            </button>
          </div>
        </div>

        {/* Filters Row */}
        <div className="flex flex-wrap items-center gap-3 py-3 border-b border-slate-800/60 bg-slate-900/50">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="absolute left-2.5 top-2.5 w-3.5 h-3.5 text-slate-500" />
            <input 
              type="text"
              placeholder="Search source IP, ID, or payload content..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-indigo-500 font-mono"
            />
          </div>

          <div className="flex items-center gap-3 flex-wrap">
            {/* Protocol Filter */}
            <div className="flex items-center gap-1.5 bg-slate-950 px-2 py-1 rounded-md border border-slate-800">
              <Layers className="w-3 h-3 text-slate-500" />
              <select 
                value={protocolFilter}
                onChange={(e) => setProtocolFilter(e.target.value)}
                className="bg-transparent text-[11px] text-slate-300 focus:outline-none pr-1 font-mono cursor-pointer"
              >
                <option value="ALL">Layer (ALL)</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="ICMP">ICMP</option>
                <option value="HTTP">HTTP</option>
              </select>
            </div>

            {/* Risk Filter */}
            <div className="flex items-center gap-1.5 bg-slate-950 px-2 py-1 rounded-md border border-slate-800">
              <AlertTriangle className="w-3 h-3 text-slate-500" />
              <select 
                value={riskFilter}
                onChange={(e) => setRiskFilter(e.target.value)}
                className="bg-transparent text-[11px] text-slate-300 focus:outline-none pr-1 font-mono cursor-pointer"
              >
                <option value="ALL">Severity (ALL)</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>

            {/* Attack Category Filter */}
            <div className="flex items-center gap-1.5 bg-slate-950 px-2 py-1 rounded-md border border-slate-800">
              <Filter className="w-3 h-3 text-slate-500" />
              <select 
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="bg-transparent text-[11px] text-slate-300 focus:outline-none pr-1 font-mono cursor-pointer"
              >
                {categories.map(cat => (
                  <option key={cat} value={cat}>{cat === "ALL" ? "Classification (ALL)" : cat}</option>
                ))}
              </select>
            </div>
          </div>
        </div>

        {/* Packing List Stream Grid */}
        <div className="flex-1 overflow-x-auto overflow-y-auto max-h-[450px] relative mt-2 rounded border border-slate-800 bg-slate-950">
          <table className="w-full text-left text-slate-300 border-collapse">
            <thead>
              <tr className="bg-slate-900 border-b border-slate-800 text-[10px] uppercase font-mono tracking-wider text-slate-400 sticky top-0 z-10">
                <th className="px-3 py-2.5">Packet ID</th>
                <th className="px-3 py-2.5">Protocol</th>
                <th className="px-3 py-2.5">Source Node / Port</th>
                <th className="px-3 py-2.5">Destination</th>
                <th className="px-3 py-2.5">Heuristics Classification</th>
                <th className="px-3 py-2.5">Size BOA</th>
                <th className="px-3 py-2.5 text-center">Threat</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-900/60 font-mono text-xs">
              {filteredPackets.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500 text-xs">
                    No matching packets detected in pipeline scroll.
                  </td>
                </tr>
              ) : (
                filteredPackets.map((pkt, idx) => {
                  const isSelected = selectedPacket?.id === pkt.id;
                  const isBlocked = blockedIps.includes(pkt.srcIp);
                  
                  return (
                    <tr 
                      key={pkt.id} 
                      onClick={() => {
                        setSelectedPacket(pkt);
                        setAiReport(null);
                        setAiError(null);
                      }}
                      className={`hover:bg-slate-900/60 transition cursor-pointer select-none ${isSelected ? 'bg-indigo-950/40 text-slate-100 border-l-2 border-indigo-500' : ''}`}
                    >
                      {/* ID */}
                      <td className="px-3 py-2.5 text-slate-400 text-[11px]">
                        {pkt.id}
                      </td>

                      {/* Protocol Accent Badge */}
                      <td className="px-3 py-2.5">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          pkt.protocol === 'TCP' ? 'bg-sky-500/10 text-sky-400' :
                          pkt.protocol === 'UDP' ? 'bg-emerald-500/10 text-emerald-400' :
                          pkt.protocol === 'ICMP' ? 'bg-amber-500/10 text-amber-500' :
                          'bg-indigo-500/10 text-indigo-400'
                        }`}>
                          {pkt.protocol}
                        </span>
                      </td>

                      {/* Src */}
                      <td className="px-3 py-2.5 font-medium text-slate-200">
                        {pkt.srcIp}
                        <span className="text-slate-500 text-[10px]">:{pkt.srcPort}</span>
                      </td>

                      {/* Dest */}
                      <td className="px-3 py-2.5 text-slate-400">
                        {pkt.destIp}
                        <span className="text-slate-600 text-[10px]">:{pkt.destPort}</span>
                      </td>

                      {/* Category Classification */}
                      <td className="px-3 py-2.5">
                        <span className={`text-[11px] ${
                          pkt.category === 'Normal' ? 'text-slate-400' :
                          pkt.category.includes('DDoS') ? 'text-rose-400 font-semibold' :
                          pkt.category.includes('SQL') ? 'text-amber-400 font-medium' :
                          'text-indigo-400'
                        }`}>
                          {isBlocked ? "Rejected Host" : pkt.category}
                        </span>
                      </td>

                      {/* Size */}
                      <td className="px-3 py-2.5 text-slate-500 text-[11px]">
                        {pkt.size}B
                      </td>

                      {/* Risk badge indicator */}
                      <td className="px-3 py-2.5 text-center">
                        <span className={`inline-block w-2.5 h-2.5 rounded-full ${
                          isBlocked ? 'bg-red-500' :
                          pkt.risk === 'low' ? 'bg-emerald-500/60' :
                          pkt.risk === 'medium' ? 'bg-amber-500' :
                          pkt.risk === 'high' ? 'bg-orange-500' : 'bg-red-500'
                        }`} title={isBlocked ? "Host Blocked" : `Risk Level: ${pkt.risk}`}></span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        
        {/* Summary Counter */}
        <div className="flex items-center justify-between text-[11px] text-slate-500 border-t border-slate-800/80 pt-3 mt-3">
          <span>Showing {filteredPackets.length} of {packets.length} buffered logs</span>
          <span className="font-mono">Secure Node Sandbox Pipeline</span>
        </div>
      </div>

      {/* PACKET INSPECTOR SIDEBAR */}
      <div id="p-inspector-sidebar" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col shadow-sm">
        <div className="border-b border-slate-800 pb-2.5 flex items-center justify-between">
          <div className="flex items-center gap-1.5">
            <Terminal className="w-4.5 h-4.5 text-indigo-400" />
            <h3 className="text-sm font-semibold text-slate-200">Packet Deep-Inspect</h3>
          </div>
          {selectedPacket && (
            <span className="text-[10px] font-mono bg-slate-800 px-2 py-0.5 rounded text-slate-400">
              {selectedPacket.id}
            </span>
          )}
        </div>

        {selectedPacket ? (
          <div className="flex-1 flex flex-col justify-between mt-4 gap-4">
            
            {/* Network properties schema info */}
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-2 bg-slate-950 rounded border border-slate-800">
                  <span className="text-slate-500 text-[10px] font-mono block">SOURCE HOST</span>
                  <span className="font-mono font-medium text-slate-200 text-xs block truncate">{selectedPacket.srcIp}</span>
                  <span className="text-slate-500 text-[10px] font-mono">Port {selectedPacket.srcPort}</span>
                </div>
                <div className="p-2 bg-slate-950 rounded border border-slate-800">
                  <span className="text-slate-500 text-[10px] font-mono block">DEST HOST</span>
                  <span className="font-mono font-medium text-slate-200 text-xs block truncate">{selectedPacket.destIp}</span>
                  <span className="text-slate-500 text-[10px] font-mono">Port {selectedPacket.destPort}</span>
                </div>
              </div>

              {/* Threat details header block */}
              <div className={`p-3 rounded-lg border text-xs ${
                selectedPacket.risk === 'critical' || selectedPacket.risk === 'high' 
                  ? 'bg-rose-500/5 border-rose-800/60 text-slate-200' 
                  : 'bg-slate-950 border-slate-800 text-slate-300'
              }`}>
                <div className="flex gap-2 items-start">
                  <ShieldAlert className={`w-4 h-4 mt-0.5 flex-shrink-0 ${
                    selectedPacket.risk === 'critical' || selectedPacket.risk === 'high' ? 'text-red-400 animate-pulse' : 'text-slate-400'
                  }`} />
                  <div>
                    <span className="font-bold text-slate-100 block">{selectedPacket.category}</span>
                    <p className="text-slate-400 text-[11px] mt-1 pr-1">{selectedPacket.details}</p>
                    {selectedPacket.flaggedRuleId && (
                      <span className="inline-block mt-2 font-mono text-[9px] bg-red-500/10 border border-red-500/30 text-red-400 px-1.5 py-0.5 rounded tracking-wide">
                        Flagged Heuristic: {selectedPacket.flaggedRuleId}
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {/* Dynamic HEX and Content Viewer */}
              <div className="rounded-lg border border-slate-800 bg-slate-950 overflow-hidden text-xs">
                <div className="bg-slate-900 border-b border-slate-800 px-3 py-1.5 flex items-center justify-between text-slate-400 font-mono text-[10px]">
                  <span>Raw Hexadecimal Payload dump</span>
                  <span>{selectedPacket.size} Bytes</span>
                </div>
                <div className="p-3 font-mono text-[11px] overflow-x-auto leading-relaxed max-h-[160px] select-all space-y-1 bg-[#010816]">
                  {/* HEX view */}
                  <div className="text-[#3b82f6]/90 break-all border-b border-slate-900 pb-2 mb-2">
                    {currentHex?.hex}
                  </div>
                  {/* String view */}
                  <div className="text-[#10b981]/90 break-all italic">
                    {selectedPacket.payload}
                  </div>
                </div>
              </div>
            </div>

            {/* AI COGNITIVE CONTROLS */}
            <div className="border-t border-slate-800 pt-4 mt-auto">
              {!aiReport && !aiLoading && (
                <div className="space-y-2.5">
                  <button 
                    onClick={() => analyzeWithGemini(selectedPacket)}
                    className="w-full flex items-center justify-center gap-2 bg-gradient-to-r from-indigo-600 to-purple-600 hover:from-indigo-500 hover:to-purple-500 text-slate-100 font-medium px-4 py-2.5 rounded-xl text-xs hover:shadow-lg transition cursor-pointer"
                  >
                    <Cpu className="w-4 h-4 animate-spin-slow" />
                    Query Gemini Threat AI
                  </button>
                  
                  {/* Block IP utility button */}
                  {!blockedIps.includes(selectedPacket.srcIp) && (
                    <button
                      onClick={() => onBlockIp(selectedPacket.srcIp)}
                      className="w-full text-slate-400 hover:text-red-400 flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 hover:border-red-900/60 bg-slate-950/20 text-xs font-mono transition cursor-pointer"
                    >
                      <Ban className="w-3.5 h-3.5" />
                      Manually Add IP to Blocklist
                    </button>
                  )}
                </div>
              )}

              {/* AI loading scanner */}
              {aiLoading && (
                <div className="p-4 bg-indigo-950/10 border border-indigo-900/40 rounded-xl space-y-3.5 animate-pulse text-xs">
                  <div className="flex items-center justify-between">
                    <span className="text-indigo-400 font-bold flex items-center gap-1.5">
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      Active Security Audit
                    </span>
                    <span className="text-[10px] font-medium text-slate-500 font-mono">Securing Assets</span>
                  </div>
                  <p className="text-slate-300 font-mono leading-tight">{aiLoadingMessage}</p>
                  <div className="w-full bg-slate-850 h-1.5 rounded-full overflow-hidden">
                    <div className="bg-indigo-500 h-full w-[65%] rounded-full animate-pulse"></div>
                  </div>
                </div>
              )}

              {/* AI Error report fallback */}
              {aiError && (
                <div className="p-3 bg-red-950/20 border border-red-900/40 rounded-xl text-xs text-red-200">
                  <span className="font-bold block mb-1">Analyzer Connection Timeout</span>
                  <p className="text-slate-400 text-[11px] mb-2">{aiError}</p>
                  <button 
                    onClick={() => analyzeWithGemini(selectedPacket)}
                    className="w-full py-1 bg-red-900/20 hover:bg-red-900/40 border border-red-800/40 rounded font-mono text-[10px]"
                  >
                    Retry Query Sequence
                  </button>
                </div>
              )}

              {/* Gemini Analytics Interactive Report Panel */}
              {aiReport && (
                <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4 max-h-[380px] overflow-y-auto text-xs relative select-text shadow-inner">
                  
                  {/* Report Card Header */}
                  <div className="flex items-center justify-between border-b border-slate-800/80 pb-2">
                    <div className="flex items-center gap-1.5">
                      <Cpu className="w-4 h-4 text-purple-400" />
                      <span className="font-semibold text-slate-200 text-xs">Diagnostic Assessment</span>
                    </div>
                    <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase font-mono ${
                      aiReport.threatCategory.includes("Normal") ? 'bg-emerald-500/10 text-emerald-400' : 'bg-red-500/10 text-red-400'
                    }`}>
                      {aiReport.threatAssessment}
                    </span>
                  </div>

                  {/* Confidence metrics */}
                  <div className="flex justify-between items-center bg-slate-900/40 p-2 rounded border border-slate-800/60 font-mono text-[10px]">
                    <span className="text-slate-500">Confidence Score:</span>
                    <span className="text-indigo-400 font-bold">{aiReport.confidenceScore}%</span>
                  </div>

                  {/* Diagnostic Summary */}
                  <div>
                    <span className="text-slate-500 text-[10px] uppercase font-mono block">Expert Threat Summary</span>
                    <p className="text-slate-300 mt-1 leading-relaxed text-[11px]">{aiReport.analysisSummary}</p>
                  </div>

                  {/* Signature inspection */}
                  <div>
                    <span className="text-slate-500 text-[10px] uppercase font-mono block">Pattern Trace Details</span>
                    <p className="text-slate-300 mt-1 font-mono text-[11px] leading-normal bg-slate-900/20 p-2 rounded border border-slate-800/60">{aiReport.signatureMatchDetails}</p>
                  </div>

                  {/* Payload interpretation */}
                  <div>
                    <span className="text-slate-500 text-[10px] uppercase font-mono block">Payload Code Interpretation</span>
                    <p className="text-slate-400 mt-1 leading-normal italic text-[11px]">"{aiReport.payloadInterpretation}"</p>
                  </div>

                  {/* Operational Mitigations list */}
                  <div className="border-t border-slate-800/60 pt-3">
                    <span className="text-slate-500 text-[10px] uppercase font-mono block">Security Mitigation Matrix</span>
                    <ul className="mt-1.5 space-y-1.5 text-[11px] text-slate-300">
                      {aiReport.recommendedMitigation.map((step, index) => (
                        <li key={index} className="flex gap-2 items-start leading-relaxed">
                          <ChevronRight className="w-3.5 h-3.5 text-indigo-400 flex-shrink-0 mt-0.5" />
                          <span>{step}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  {/* Show API Key configured banner only if missing */}
                  {!apiKeyStatus && (
                    <div className="mt-3 p-2 bg-amber-500/10 border border-amber-800/40 rounded text-[10px] text-amber-500 italic font-mono leading-relaxed">
                      API key info: Currently running Local heuristics fallback. Configure your actual key inside Settings secrets to unlock live AI reviews.
                    </div>
                  )}
                </div>
              )}
            </div>

          </div>
        ) : (
          <div className="flex-1 flex flex-col items-center justify-center text-center p-8 text-xs text-slate-500 min-h-[350px]">
            <Terminal className="w-8 h-8 text-slate-700 mb-2" />
            <p className="font-mono">No network packet currently inspected.</p>
            <p className="text-[11px] font-sans text-slate-500 mt-1 max-w-[200px]">Select any transaction row inside the stream list to unpack hex fields or audit trace rules.</p>
          </div>
        )}
      </div>

    </div>
  );
}
