/**
 * Network IDS Schema Types
 */

export interface IPacket {
  id: string;
  timestamp: string;
  srcIp: string;
  srcPort: number;
  destIp: string;
  destPort: number;
  protocol: 'TCP' | 'UDP' | 'ICMP' | 'HTTP';
  size: number; // bytes
  payload: string;
  risk: 'low' | 'medium' | 'high' | 'critical';
  category: 'Normal' | 'DDoS SYN Flood' | 'SQL Injection' | 'Brute Force SSH' | 'Port Scan' | 'Malicious Payload';
  flaggedRuleId?: string;
  details?: string;
}

export interface IDSStats {
  totalPackets: number;
  totalAnomalies: number;
  blockedIpsCount: number;
  avgPacketSize: number;
  protocols: { name: string; count: number }[];
  threats: { name: string; count: number }[];
}

export interface IDSRule {
  id: string;
  name: string;
  type: 'threshold' | 'signature' | 'protocol';
  enabled: boolean;
  metric: string;
  thresholdValue?: number;
  pattern?: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  hits: number;
}

export interface IDSConfig {
  simulationMode: 'normal' | 'ddos' | 'sql_injection' | 'brute_force' | 'port_scan';
  simulationSpeed: number; // updates per sec (e.g. 5, 10, 20)
  autoBlockHighRisk: boolean;
  customSignature?: string;
}

export interface GeminiAnalysisReport {
  packetId: string;
  threatAssessment: string; // High, Critical, None, etc.
  threatCategory: string;
  confidenceScore: number; // 0 to 100
  analysisSummary: string;
  signatureMatchDetails: string;
  payloadInterpretation: string;
  recommendedMitigation: string[];
}
