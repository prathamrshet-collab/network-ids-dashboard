import React from "react";
import { ShieldCheck, ShieldAlert, Activity, Ban, Radio } from "lucide-react";
import { IDSStats } from "../types";

interface NetworkStatsProps {
  stats: IDSStats & { totalProcessed: number; anomalyRate: number };
  systemActive: boolean;
}

export function NetworkStats({ stats, systemActive }: NetworkStatsProps) {
  // Safe defaults
  const total = stats.totalProcessed ?? 0;
  const anomalies = stats.totalAnomalies ?? 0;
  const rate = stats.anomalyRate ?? 0;
  const blockedCount = stats.blockedIpsCount ?? 0;
  const avgSize = stats.avgPacketSize ?? 0;

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
      {/* CARD 1: Engine Status */}
      <div id="stat-engine-status" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm relative overflow-hidden">
        <div className="absolute top-0 right-0 w-16 h-16 bg-blue-500/5 rounded-full blur-xl"></div>
        <div className="flex items-center justify-between">
          <span className="text-xs text-slate-400 font-medium tracking-tight">Security Pipeline</span>
          <div className={`p-1.5 rounded-lg ${systemActive ? 'bg-emerald-500/10 text-emerald-400' : 'bg-amber-500/10 text-amber-500'}`}>
            <Activity className={`w-4 h-4 ${systemActive ? 'animate-pulse' : ''}`} />
          </div>
        </div>
        <div className="mt-4">
          <div className="flex items-center gap-2">
            <span className="font-mono text-xl font-bold text-slate-100">
              {systemActive ? "ACTIVE" : "STANDBY"}
            </span>
            <span className="flex h-2.5 w-2.5 relative">
              <span className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${systemActive ? 'bg-emerald-400' : 'bg-amber-400'}`}></span>
              <span className={`relative inline-flex rounded-full h-2.5 w-2.5 ${systemActive ? 'bg-emerald-500' : 'bg-amber-500'}`}></span>
            </span>
          </div>
          <span className="text-xs text-slate-400 mt-1 block">Inspect Mode: Simulating</span>
        </div>
      </div>

      {/* CARD 2: Total Packets */}
      <div id="stat-total-packets" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm relative overflow-hidden">
        <div className="absolute top-0 right-0 w-16 h-16 bg-indigo-500/5 rounded-full blur-xl"></div>
        <div className="flex items-center justify-between">
          <span className="text-xs text-slate-400 font-medium tracking-tight">Analyzed Packets</span>
          <div className="p-1.5 rounded-lg bg-indigo-500/10 text-indigo-400">
            <Radio className="w-4 h-4" />
          </div>
        </div>
        <div className="mt-4">
          <h3 className="font-mono text-2xl font-bold text-slate-100 tracking-tight">
            {total.toLocaleString()}
          </h3>
          <span className="text-xs text-slate-400 mt-1 block">Live stream packet stream</span>
        </div>
      </div>

      {/* CARD 3: Threats Blocked */}
      <div id="stat-anomalies-detected" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm relative overflow-hidden">
        <div className="absolute top-0 right-0 w-16 h-16 bg-rose-500/5 rounded-full blur-xl"></div>
        <div className="flex items-center justify-between">
          <span className="text-xs text-slate-400 font-medium tracking-tight">Detections</span>
          <div className={`p-1.5 rounded-lg ${anomalies > 0 ? "bg-rose-500/10 text-rose-400" : "bg-slate-800 text-slate-400"}`}>
            <ShieldAlert className="w-4 h-4" />
          </div>
        </div>
        <div className="mt-4">
          <h3 className={`font-mono text-2xl font-bold tracking-tight ${anomalies > 0 ? "text-rose-400" : "text-slate-100"}`}>
            {anomalies.toLocaleString()}
          </h3>
          <span className="text-xs text-slate-400 mt-1 block">Malicious signatures blocked</span>
        </div>
      </div>

      {/* CARD 4: Threat Rate */}
      <div id="stat-anomaly-ratio" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm relative overflow-hidden">
        <div className="absolute top-0 right-0 w-16 h-16 bg-amber-500/5 rounded-full blur-xl"></div>
        <div className="flex items-center justify-between">
          <span className="text-xs text-slate-400 font-medium tracking-tight">Anomaly Rate</span>
          <div className={`p-1.5 rounded-lg ${rate > 5 ? "bg-amber-500/10 text-amber-400" : "bg-emerald-500/10 text-emerald-400"}`}>
            <ShieldCheck className="w-4 h-4" />
          </div>
        </div>
        <div className="mt-4">
          <h3 className={`font-mono text-2xl font-bold tracking-tight ${rate > 5 ? "text-amber-400" : "text-emerald-400"}`}>
            {rate}%
          </h3>
          <span className="text-xs text-slate-400 mt-1 block">Threat density ratio</span>
        </div>
      </div>

      {/* CARD 5: Firewall Rules */}
      <div id="stat-active-banned" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm relative overflow-hidden">
        <div className="absolute top-0 right-0 w-16 h-16 bg-emerald-500/5 rounded-full blur-xl"></div>
        <div className="flex items-center justify-between">
          <span className="text-xs text-slate-400 font-medium tracking-tight">Active Blocks</span>
          <div className="p-1.5 rounded-lg bg-emerald-500/10 text-emerald-400">
            <Ban className="w-4 h-4" />
          </div>
        </div>
        <div className="mt-4">
          <h3 className="font-mono text-2xl font-bold text-slate-100 tracking-tight">
            {blockedCount} <span className="text-xs text-slate-500 font-normal">IPs</span>
          </h3>
          <span className="text-xs text-slate-400 mt-1 block">Blocked payload length: {avgSize}B</span>
        </div>
      </div>
    </div>
  );
}
