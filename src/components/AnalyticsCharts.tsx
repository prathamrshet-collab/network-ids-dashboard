import React from "react";
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  CartesianGrid,
  Legend
} from "recharts";
import { IDSStats } from "../types";

interface AnalyticsChartsProps {
  stats: IDSStats & { recentRates: { time: string; rate: number }[]; anomalyRate: number };
}

// Colors for charting
const COLORS = ["#3b82f6", "#10b981", "#f59e0b", "#ec4899", "#ef4444", "#8b5cf6"];

export function AnalyticsCharts({ stats }: AnalyticsChartsProps) {
  const pData = stats.protocols || [];
  const tData = (stats.threats || []).filter(t => t.name !== "Normal" && t.count > 0);
  const rateData = stats.recentRates || [];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      
      {/* CHART 1: Real-time PPS Throughput Traffic */}
      <div id="p-pps-chart" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm lg:col-span-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-200">Real-Time Throughput Ratio</h3>
          <span className="text-xs text-slate-400">Total volume of verified transmission packets per second (PPS)</span>
        </div>
        <div className="h-64 mt-4 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={rateData} margin={{ top: 10, right: 10, left: -25, bottom: 0 }}>
              <XAxis 
                dataKey="time" 
                tick={{ fill: '#64748b', fontSize: 10 }} 
                stroke="#334155"
              />
              <YAxis 
                tick={{ fill: '#64748b', fontSize: 10 }} 
                stroke="#334155"
              />
              <Tooltip
                contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px' }}
                labelStyle={{ color: '#94a3b8', fontWeight: 'bold' }}
                itemStyle={{ color: '#3b82f6' }}
              />
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <Line
                type="monotone"
                dataKey="rate"
                name="Packets/Sec"
                stroke="#6366f1"
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 4 }}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* CHART 2: Protocol Breakdown */}
      <div id="p-protocol-chart" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm">
        <div>
          <h3 className="text-sm font-semibold text-slate-200">Protocol Distribution</h3>
          <span className="text-xs text-slate-400">Relative distribution of internet session layers</span>
        </div>
        <div className="h-48 mt-4 flex justify-center items-center relative">
          {pData.length === 0 || pData.every(p => p.count === 0) ? (
            <span className="text-xs text-slate-500 font-mono">No protocol metrics logged yet</span>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={pData}
                  cx="50%"
                  cy="50%"
                  innerRadius={50}
                  outerRadius={75}
                  paddingAngle={3}
                  dataKey="count"
                >
                  {pData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px' }}
                  itemStyle={{ fontSize: '11px' }}
                />
              </PieChart>
            </ResponsiveContainer>
          )}
          {/* Inner legend overlays in relative space */}
        </div>
        
        {/* Simple Legend List */}
        <div className="grid grid-cols-2 gap-2 mt-2 pt-2 border-t border-slate-800/80">
          {pData.map((p, idx) => (
            <div key={p.name} className="flex items-center gap-2">
              <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: COLORS[idx % COLORS.length] }}></span>
              <span className="text-xs text-slate-300 font-mono font-medium">{p.name}: {p.count}</span>
            </div>
          ))}
        </div>
      </div>

      {/* CHART 3: Detected Attack Vectors */}
      <div id="p-threat-bar-chart" className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between shadow-sm lg:col-span-3">
        <div>
          <div className="flex justify-between items-center">
            <div>
              <h3 className="text-sm font-semibold text-slate-200">Anomaly Distribution Matrix</h3>
              <span className="text-xs text-slate-400 font-medium">Breakdown of specific identified malware and breach threats</span>
            </div>
            <div className="text-xs bg-rose-500/10 text-rose-400 px-2 py-0.5 rounded font-mono font-medium">
              Real-time signature trace
            </div>
          </div>
        </div>
        
        <div className="h-56 mt-4 w-full">
          {tData.length === 0 ? (
            <div className="h-full flex items-center justify-center text-slate-500 text-xs font-mono">
              Waiting for attack profiles to generate threat patterns...
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={tData} margin={{ top: 10, right: 10, left: -25, bottom: 0 }}>
                <XAxis 
                  dataKey="name" 
                  tick={{ fill: '#64748b', fontSize: 10 }} 
                  stroke="#334155"
                />
                <YAxis 
                  tick={{ fill: '#64748b', fontSize: 10 }} 
                  stroke="#334155"
                />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px' }}
                  itemStyle={{ color: '#ef4444' }}
                />
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <Bar dataKey="count" name="Frequency" fill="#f43f5e" radius={[4, 4, 0, 0]}>
                  {tData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.name.includes("DDoS") ? "#f43f5e" : entry.name.includes("SQL") ? "#f59e0b" : "#8b5cf6"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

    </div>
  );
}
