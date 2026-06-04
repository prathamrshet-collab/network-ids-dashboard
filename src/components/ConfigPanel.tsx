import React, { useState } from "react";
import { 
  Plus, ShieldAlert, Sliders, Ban, ShieldCheck, 
  Settings, Play, Pause, ChevronRight, Check, X 
} from "lucide-react";
import { IDSConfig, IDSRule } from "../types";

interface ConfigPanelProps {
  config: IDSConfig;
  onUpdateConfig: (newConfig: Partial<IDSConfig>) => void;
  rules: IDSRule[];
  onToggleRule: (id: string) => void;
  onUpdateRuleThreshold: (id: string, val: number) => void;
  blockedIps: string[];
  onAddBlockedIp: (ip: string) => void;
  onRemoveBlockedIp: (ip: string) => void;
}

export function ConfigPanel({
  config,
  onUpdateConfig,
  rules,
  onToggleRule,
  onUpdateRuleThreshold,
  blockedIps,
  onAddBlockedIp,
  onRemoveBlockedIp
}: ConfigPanelProps) {
  // Local state for manually banning an IP
  const [newBanIp, setNewBanIp] = useState("");
  const [ipError, setIpError] = useState("");

  const handleAddBan = (e: React.FormEvent) => {
    e.preventDefault();
    setIpError("");

    const ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    if (!ipRegex.test(newBanIp.trim())) {
      setIpError("Please provide a valid IPv4 address structure");
      return;
    }

    onAddBlockedIp(newBanIp.trim());
    setNewBanIp("");
  };

  const threatProfiles = [
    { id: "normal", label: "Normal Operations", desc: "Standard TCP/UDP/HTTP background session heartbeats" },
    { id: "ddos", label: "DDoS Attack Vector (SYN FLOOD)", desc: "Floods the web server with half-open TCP handshakes" },
    { id: "sql_injection", label: "SQL Injection Probe Suite", desc: "Injects malformed query elements looking for leaks" },
    { id: "brute_force", label: "SSH Brute-Force Sequence", desc: "Triggers sequential password dictionary hits on Port 22" },
    { id: "port_scan", label: "Malicious Port Scan Sweep", desc: "Sequentially probes multiple target ports looking for entry points" }
  ];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

      {/* COLUMN 1: Profile Simulation Trigger Engine */}
      <div id="c-profile-simulation" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm">
        <div>
          <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Sliders className="w-4 h-4 text-indigo-400" />
            Threat Simulation Engine
          </h3>
          <span className="text-xs text-slate-400">Trigger standard attack arrays to inspect real-time detection loops</span>
        </div>

        {/* Dynamic Selector Profile Buttons */}
        <div className="space-y-3 mt-4 self-stretch flex-1">
          {threatProfiles.map((profile) => {
            const isCurrentlySelected = config.simulationMode === profile.id;
            return (
              <button
                key={profile.id}
                onClick={() => onUpdateConfig({ simulationMode: profile.id as IDSConfig['simulationMode'] })}
                className={`w-full text-left p-3 rounded-lg border transition text-xs relative cursor-pointer block ${
                  isCurrentlySelected
                    ? "bg-indigo-950/40 border-indigo-500/80 text-indigo-200 shadow-sm"
                    : "bg-slate-950 border-slate-800 hover:border-slate-700 hover:bg-slate-950/80 text-slate-300"
                }`}
              >
                <div className="flex items-center justify-between font-semibold">
                  <span className={`${isCurrentlySelected ? "text-indigo-400" : ""}`}>{profile.label}</span>
                  {isCurrentlySelected && (
                    <span className="flex h-2 w-2 relative">
                      <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-indigo-400 opacity-75"></span>
                      <span className="relative inline-flex rounded-full h-2 w-2 bg-indigo-500"></span>
                    </span>
                  )}
                </div>
                <p className="text-[10.5px] text-slate-500 mt-1.5 leading-normal">{profile.desc}</p>
              </button>
            );
          })}
        </div>

        {/* Config metrics adjusts */}
        <div className="border-t border-slate-800/80 pt-4 mt-4 space-y-3">
          <div>
            <div className="flex justify-between items-center text-xs mb-1">
              <span className="text-slate-400">Simulation Packet Speed Ratio</span>
              <span className="font-mono text-slate-300">{config.simulationSpeed} cycles/sec</span>
            </div>
            <input 
              type="range"
              min={1}
              max={20}
              value={config.simulationSpeed}
              onChange={(e) => onUpdateConfig({ simulationSpeed: Number(e.target.value) })}
              className="w-full accent-indigo-500 bg-slate-950 rounded-lg appearance-none h-1 cursor-pointer"
            />
          </div>

          <div className="flex items-center justify-between text-xs pt-1">
            <span className="text-slate-400">Automated Smart IP Blocking</span>
            <button
              onClick={() => onUpdateConfig({ autoBlockHighRisk: !config.autoBlockHighRisk })}
              className={`w-9 h-5 rounded-full p-0.5 transition-colors duration-200 ease-in-out focus:outline-none ${
                config.autoBlockHighRisk ? "bg-emerald-500" : "bg-slate-800"
              }`}
            >
              <div 
                className={`w-4 h-4 rounded-full bg-white transition-transform duration-200 ease-in-out ${
                  config.autoBlockHighRisk ? "transform translate-x-4" : ""
                }`}
              />
            </button>
          </div>
        </div>
      </div>

      {/* COLUMN 2: Analytical Rules Engine inspector */}
      <div id="c-rules-engine" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm lg:col-span-2">
        <div className="border-b border-slate-800 pb-3 flex justify-between items-center">
          <div>
            <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Signature & Gate Detection Rules
            </h3>
            <span className="text-xs text-slate-400">Adjust heuristics triggers and view hits count on the active wire</span>
          </div>
          <span className="text-[10px] font-mono font-medium px-2 py-0.5 bg-emerald-500/10 text-emerald-400 rounded">
            Analyzer Core Live
          </span>
        </div>

        {/* Dynamic list of Rules with adjust inputs */}
        <div className="divide-y divide-slate-800 flex-1 overflow-y-auto max-h-[380px] pr-1.5 mt-2 space-y-3.5 pt-1.5">
          {rules.map((rule) => (
            <div key={rule.id} className="pt-3.5 pb-1 flex flex-col sm:flex-row gap-4 items-start sm:items-center justify-between">
              <div className="max-w-md">
                <div className="flex items-center gap-2">
                  <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold uppercase tracking-wide tracking-wider ${
                    rule.severity === 'critical' ? 'bg-red-500/10 text-red-400 border border-red-500/20' :
                    rule.severity === 'high' ? 'bg-orange-500/10 text-orange-400 border border-orange-500/20' :
                    'bg-slate-800 text-slate-400'
                  }`}>
                    {rule.severity}
                  </span>
                  <span className="text-xs font-semibold text-slate-200">{rule.name}</span>
                </div>
                
                <p className="text-[11px] text-slate-500 mt-1 font-mono">
                  Trigger threshold context: <span className="text-slate-400">{rule.metric}</span>
                  {rule.pattern && <span className="text-indigo-400 ml-1 truncate">({rule.pattern})</span>}
                </p>
                <div className="mt-1.5 flex items-center gap-4 text-[11px] font-mono text-slate-500">
                  <span>Hits registered: <strong className="text-rose-400 font-bold">{rule.hits}</strong></span>
                  <span>ID: {rule.id}</span>
                </div>
              </div>

              {/* Adjust and Toggle controls */}
              <div className="flex items-center gap-3 w-full sm:w-auto justify-between sm:justify-start">
                {/* Numeric threshold adjuster if applicable */}
                {rule.thresholdValue !== undefined && !rule.pattern && (
                  <div className="flex items-center gap-1.5">
                    <span className="text-[11px] text-slate-500 font-mono">Threshold:</span>
                    <input 
                      type="number"
                      value={rule.thresholdValue}
                      onChange={(e) => onUpdateRuleThreshold(rule.id, Number(e.target.value))}
                      className="w-14 px-1 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-200 font-mono text-xs text-center focus:outline-none focus:border-emerald-500"
                    />
                  </div>
                )}

                {/* Enable toggle button */}
                <button
                  onClick={() => onToggleRule(rule.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer transition ${
                    rule.enabled 
                      ? 'bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/20' 
                      : 'bg-slate-800 hover:bg-slate-750 text-slate-500 border border-transparent'
                  }`}
                >
                  {rule.enabled ? "Trigger Active" : "Trigger Paused"}
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* COLUMN 3: Active Banned Host List (Firewall Shield) */}
      <div id="c-blocked-list" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm lg:col-span-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Ban className="w-4 h-4 text-red-500 focus:outline-none" />
            Active Banned Host Firewall (IP Rule List)
          </h3>
          <span className="text-xs text-slate-400">Incoming packets originating from these addresses are flagged and black-listed immediately</span>
        </div>

        {/* Add ban input form */}
        <form onSubmit={handleAddBan} className="mt-4 flex gap-2">
          <div className="relative flex-1">
            <input 
              type="text"
              placeholder="E.g., 185.120.45.67"
              value={newBanIp}
              onChange={(e) => {
                setNewBanIp(e.target.value);
                setIpError("");
              }}
              className="w-full pl-3 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-red-500"
            />
          </div>
          <button
            type="submit"
            className="px-3.5 py-1.5 bg-red-950/20 hover:bg-red-950/40 border border-red-500/30 hover:border-red-500/50 text-red-400 rounded-lg text-xs font-semibold flex items-center gap-1 transition cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            Add host block
          </button>
        </form>
        {ipError && <p className="text-[11px] text-red-400 mt-1 font-mono">{ipError}</p>}

        {/* Scroll block list IPs */}
        <div className="flex-1 mt-4 overflow-y-auto max-h-[160px] border border-slate-800/60 bg-slate-950 rounded px-2 divide-y divide-slate-850">
          {blockedIps.length === 0 ? (
            <p className="text-xs text-slate-500 text-center py-8 font-mono">No host IPs blocked. Core secure.</p>
          ) : (
            blockedIps.map((ip) => (
              <div key={ip} className="py-2.5 px-1.5 flex items-center justify-between text-xs font-mono">
                <span className="text-slate-300 font-semibold">{ip}</span>
                <button
                  onClick={() => onRemoveBlockedIp(ip)}
                  className="text-slate-400 hover:text-emerald-400 p-1 rounded-md hover:bg-slate-900 transition flex items-center gap-1 cursor-pointer text-[11px]"
                >
                  <X className="w-3.5 h-3.5 text-slate-500" />
                  Unblock host
                </button>
              </div>
            ))
          )}
        </div>
      </div>

    </div>
  );
}
