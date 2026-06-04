import React, { useState, useEffect } from "react";
import { 
  Shield, Activity, Settings, HelpCircle, 
  Terminal, ShieldAlert, Cpu, RefreshCw, Radio
} from "lucide-react";
import { IPacket, IDSStats, IDSRule, IDSConfig } from "./types";
import { NetworkStats } from "./components/NetworkStats";
import { AnalyticsCharts } from "./components/AnalyticsCharts";
import { PacketStream } from "./components/PacketStream";
import { ConfigPanel } from "./components/ConfigPanel";

export default function App() {
  // Navigation tabs state
  const [activeTab, setActiveTab] = useState<"dashboard" | "firewall">("dashboard");
  const [systemActive, setSystemActive] = useState(true);

  // Core IDS states
  const [packets, setPackets] = useState<IPacket[]>([]);
  const [stats, setStats] = useState<(IDSStats & { totalProcessed: number; anomalyRate: number; recentRates: any[] }) | null>(null);
  const [rules, setRules] = useState<IDSRule[]>([]);
  const [config, setConfig] = useState<IDSConfig | null>(null);
  const [blockedIps, setBlockedIps] = useState<string[]>([]);
  
  // Loading indicators
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Fetch all initial data
  const fetchAllData = async (isSilent = false) => {
    if (!isSilent) setRefreshing(true);
    try {
      const [pktsRes, statsRes, rulesRes, configRes, blockedRes] = await Promise.all([
        fetch("/api/packets"),
        fetch("/api/stats"),
        fetch("/api/rules"),
        fetch("/api/config"),
        fetch("/api/blocked-ips")
      ]);

      if (pktsRes.ok) setPackets(await pktsRes.json());
      if (statsRes.ok) setStats(await statsRes.json());
      if (rulesRes.ok) setRules(await rulesRes.json());
      if (configRes.ok) setConfig(await configRes.json());
      if (blockedRes.ok) setBlockedIps(await blockedRes.json());
    } catch (err) {
      console.error("Error synchronizing telemetry with server:", err);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  // Run initial fetch on mount
  useEffect(() => {
    fetchAllData();
  }, []);

  // Poll database packets and stats incrementally if system is active
  useEffect(() => {
    if (!systemActive) return;

    const interval = setInterval(() => {
      fetchAllData(true);
    }, 1500);

    return () => clearInterval(interval);
  }, [systemActive]);

  // Handle configuration updates
  const handleUpdateConfig = async (newConfig: Partial<IDSConfig>) => {
    try {
      const res = await fetch("/api/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(newConfig)
      });
      if (res.ok) {
        const data = await res.json();
        setConfig(data.config);
      }
    } catch (err) {
      console.error("Failed to update simulation configuration:", err);
    }
  };

  // Handle Rule Toggle
  const handleToggleRule = async (id: string) => {
    try {
      const res = await fetch("/api/rules/toggle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id })
      });
      if (res.ok) {
        const data = await res.json();
        setRules(data.rules);
      }
    } catch (err) {
      console.error("Failed to toggle heuristics rule status:", err);
    }
  };

  // Handle Rule Threshold changes
  const handleUpdateRuleThreshold = async (id: string, thresholdValue: number) => {
    try {
      const res = await fetch("/api/rules/update", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id, thresholdValue })
      });
      if (res.ok) {
        const data = await res.json();
        setRules(data.rules);
      }
    } catch (err) {
      console.error("Failed to patch trigger metrics threshold value:", err);
    }
  };

  // Handle manually banning an IP host
  const handleAddBlockedIp = async (ip: string) => {
    try {
      const res = await fetch("/api/blocked-ips/add", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
      });
      if (res.ok) {
        const data = await res.json();
        setBlockedIps(data.blockedIps);
      }
    } catch (err) {
      console.error("Failed to execute host ban operation:", err);
    }
  };

  // Handle un-banning blocked host IP
  const handleRemoveBlockedIp = async (ip: string) => {
    try {
      const res = await fetch("/api/blocked-ips/remove", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
      });
      if (res.ok) {
        const data = await res.json();
        setBlockedIps(data.blockedIps);
      }
    } catch (err) {
      console.error("Failed to dissolve firewall host ban IP:", err);
    }
  };

  // Flushes/Clears packet stream buffer logs
  const handleFlushLogs = async () => {
    try {
      const res = await fetch("/api/packets/clear", { method: "POST" });
      if (res.ok) {
        setPackets([]);
      }
    } catch (err) {
      console.error("Failed to clear virtual packet logs buffer:", err);
    }
  };

  return (
    <div className="bg-slate-950 text-slate-100 min-h-screen font-sans flex flex-col justify-between" id="root-viewport">
      {/* 1. UPPER HEADER LEVEL CONSOLE BAR */}
      <header className="border-b border-slate-800 bg-[#070d19] sticky top-0 z-50 px-4 sm:px-6 py-3 shadow-md" id="app-header-console">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
          
          {/* Logo Brand section */}
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-indigo-500/15 border border-indigo-500/30 text-indigo-400 rounded-xl">
              <Shield className="w-5.5 h-5.5 animate-spin-slow" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-bold tracking-tight text-slate-100 font-mono">CORE-IDS ENGINE</h1>
                <span className="text-[10px] font-mono px-1.5 py-0.5 bg-indigo-500/10 text-indigo-400 border border-indigo-500/20 rounded">
                  v2.8.0
                </span>
              </div>
              <p className="text-[11px] text-slate-400">Network Intrusion Detection System & Cyber Operations Center</p>
            </div>
          </div>

          {/* Configuration and quick toggle controls */}
          <div className="flex flex-wrap items-center gap-3 self-stretch sm:self-auto justify-between">
            {/* Simulation controls */}
            <div className="flex bg-slate-900 rounded-lg p-0.5 border border-slate-800">
              <button
                onClick={() => setSystemActive(true)}
                className={`px-3 py-1.5 rounded-md text-xs font-semibold flex items-center gap-1.5 transition cursor-pointer ${
                  systemActive ? "bg-indigo-600 text-slate-100" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Activity className="w-3.5 h-3.5" />
                Live Monitoring
              </button>
              <button
                onClick={() => setSystemActive(false)}
                className={`px-3 py-1.5 rounded-md text-xs font-semibold flex items-center gap-1.5 transition cursor-pointer ${
                  !systemActive ? "bg-amber-600 text-slate-100" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Radio className="w-3.5 h-3.5" />
                Standby/Pause
              </button>
            </div>

            {/* Force query refresh indicator */}
            <button
              onClick={() => fetchAllData()}
              disabled={refreshing}
              className={`p-2 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-lg text-slate-400 hover:text-slate-200 transition cursor-pointer focus:outline-none ${
                refreshing ? "rotate-180 duration-500" : ""
              }`}
              title="Force pipeline status refresh sync"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

        </div>
      </header>

      {/* 2. TAB CONTROL NAVIGATION SUB-BAR */}
      <nav className="bg-slate-900 border-b border-slate-800 px-4 sm:px-6" id="app-nav-tabs">
        <div className="max-w-7xl mx-auto flex gap-4">
          <button
            onClick={() => setActiveTab("dashboard")}
            className={`py-3.5 text-xs font-semibold tracking-wider font-mono border-b-2 transition cursor-pointer ${
              activeTab === "dashboard"
                ? "border-indigo-500 text-indigo-400 font-bold"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            📊 PIPELINE OPERATIONS DASHBOARD
          </button>
          <button
            onClick={() => setActiveTab("firewall")}
            className={`py-3.5 text-xs font-semibold tracking-wider font-mono border-b-2 transition cursor-pointer ${
              activeTab === "firewall"
                ? "border-indigo-500 text-indigo-400 font-bold"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            🛡️ FIREWALL & RULES ENGINE
          </button>
        </div>
      </nav>

      {/* 3. CORE ANALYTICAL PANEL CANVAS SPACE */}
      <main className="max-w-7xl mx-auto p-4 sm:p-6 flex-1 w-full space-y-6" id="app-main-content">
        
        {loading ? (
          <div className="h-96 flex flex-col items-center justify-center text-center space-y-3.5">
            <RefreshCw className="w-8 h-8 text-indigo-500 animate-spin" />
            <p className="font-mono text-xs text-slate-400">Loading secure analytical telemetry. Bootstrapping simulated loops...</p>
          </div>
        ) : (
          <>
            {/* Quick alert bar warning if currently under attack profile simulation */}
            {config && config.simulationMode !== 'normal' && (
              <div className="p-3 bg-red-950/25 border border-red-900/60 rounded-xl text-xs text-slate-300 flex items-center justify-between gap-3 animate-pulse">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-red-400" />
                  <span>
                    Active Cyber Assessment Simulation: The engine is currently reproducing a 
                    <strong className="text-red-400 uppercase font-bold text-[12px] ml-1">
                      {config.simulationMode.replace("_", " ")}
                    </strong> threat pipeline event on the target network block.
                  </span>
                </div>
                <button 
                  onClick={() => handleUpdateConfig({ simulationMode: 'normal' })}
                  className="px-2.5 py-1 bg-red-900/20 hover:bg-red-900/40 border border-red-800/40 text-[11px] font-semibold text-red-200 rounded transition cursor-pointer"
                >
                  Return to Normal Operations
                </button>
              </div>
            )}

            {/* Global statistics block always visible in relative operations screen */}
            {stats && <NetworkStats stats={stats} systemActive={systemActive} />}

            {/* Navigational views conditional branching */}
            {activeTab === "dashboard" ? (
              <div className="space-y-6" id="tab-dashboard-view">
                {/* Embedded dynamic metrics visual vector plots */}
                {stats && <AnalyticsCharts stats={stats} />}

                {/* Main scroll transactional log grid list */}
                <PacketStream 
                  packets={packets}
                  onClear={handleFlushLogs}
                  onBlockIp={handleAddBlockedIp}
                  blockedIps={blockedIps}
                />
              </div>
            ) : (
              <div className="space-y-6" id="tab-firewall-view">
                {/* Advanced configuration panel containing simulated vectors, heuristics rules rules, blocked lists */}
                {config && (
                  <ConfigPanel 
                    config={config}
                    onUpdateConfig={handleUpdateConfig}
                    rules={rules}
                    onToggleRule={handleToggleRule}
                    onUpdateRuleThreshold={handleUpdateRuleThreshold}
                    blockedIps={blockedIps}
                    onAddBlockedIp={handleAddBlockedIp}
                    onRemoveBlockedIp={handleRemoveBlockedIp}
                  />
                )}
              </div>
            )}
          </>
        )}
      </main>

      {/* 4. OPERATIONS WORKSPACE FOOTER */}
      <footer className="border-t border-slate-800 bg-[#070d19] py-4 px-6 text-center text-slate-500 text-xs font-mono" id="app-footer">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row justify-between items-center gap-3">
          <span>COOPERATIVE ID SECURE NETWORK SYSTEMS</span>
          <div className="flex gap-4">
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
              Secure Virtual Node Online
            </span>
            <span className="text-slate-600">UTC: 2026-06-04</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
