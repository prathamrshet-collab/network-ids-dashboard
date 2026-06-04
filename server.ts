import express from "express";
import path from "path";
import { createServer as createViteServer } from "vite";
import { GoogleGenAI, Type } from "@google/genai";
import { IPacket, IDSStats, IDSRule, IDSConfig, GeminiAnalysisReport } from "./src/types";

// Start server function
async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // In-memory state
  let packetList: IPacket[] = [];
  const maxPackets = 150;

  // Track global stats over current run
  let totalProcessed = 0;
  let anomalyProcessed = 0;
  let totalBytes = 0;

  const protocolCounts = {
    TCP: 0,
    UDP: 0,
    ICMP: 0,
    HTTP: 0
  };

  const categoryCounts = {
    Normal: 0,
    'DDoS SYN Flood': 0,
    'SQL Injection': 0,
    'Brute Force SSH': 0,
    'Port Scan': 0,
    'Malicious Payload': 0
  };

  const blockedIps = new Set<string>([
    "198.51.100.99",
    "203.0.113.150"
  ]);

  // Standard pre-defined rules
  const rules: IDSRule[] = [
    {
      id: "R-101",
      name: "TCP SYN Flood Detection",
      type: "threshold",
      enabled: true,
      metric: "TCP SYN packets threshold",
      thresholdValue: 15,
      severity: "critical",
      hits: 0
    },
    {
      id: "R-102",
      name: "SQL Injection Payload Scan",
      type: "signature",
      enabled: true,
      metric: "Payload signatures",
      pattern: "(UNION SELECT|DROP TABLE|OR '1'='1'|SELECT \\* FROM)",
      severity: "high",
      hits: 0
    },
    {
      id: "R-103",
      name: "SSH Brute Force Filter",
      type: "threshold",
      enabled: true,
      metric: "Port 22 rapid attempts",
      thresholdValue: 5,
      severity: "high",
      hits: 0
    },
    {
      id: "R-104",
      name: "Scan Activity Detector",
      type: "protocol",
      enabled: true,
      metric: "Sequential destination ports",
      thresholdValue: 6,
      severity: "medium",
      hits: 0
    },
    {
      id: "R-105",
      name: "ICMP Large Payload Alert",
      type: "signature",
      enabled: true,
      metric: "ICMP packet length gate",
      thresholdValue: 1000,
      severity: "medium",
      hits: 0
    }
  ];

  let config: IDSConfig = {
    simulationMode: "normal",
    simulationSpeed: 5, // packets per cycle
    autoBlockHighRisk: true,
    customSignature: ""
  };

  // Keep a rolling window of recent packet rates per second
  const recentRates: { time: string; rate: number }[] = [];
  const maxHistorySec = 20;

  // Initialize history with dummy zeros
  for (let i = maxHistorySec; i >= 1; i--) {
    const d = new Date(Date.now() - i * 1000);
    const label = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    recentRates.push({ time: label, rate: 0 });
  }

  let packetsThisSecond = 0;

  // Track scanning states sequentially for the generator
  let scanPortIndex = 20;
  let rapidSSHAttempts = 0;
  let synFloodCounter = 0;

  // Helper arrays for generating simulated normal traffic
  const normalIps = [
    "192.168.1.10", "192.168.1.24", "192.168.1.42", "192.168.1.15",
    "10.0.0.8", "10.0.0.12", "172.16.0.4", "8.8.8.8", "1.1.1.1",
    "142.250.190.46", "34.120.177.228"
  ];

  const destIps = [
    "192.168.1.1", "192.168.1.100", "192.168.1.200", "10.0.0.1"
  ];

  // Populate some initial packets so the user is greeted with some data
  function generateSinglePacket(modeOverride?: string): IPacket {
    const activeMode = modeOverride || config.simulationMode;
    const now = new Date();
    const timestampStr = now.toISOString();

    let srcIp = normalIps[Math.floor(Math.random() * normalIps.length)];
    let destIp = destIps[Math.floor(Math.random() * destIps.length)];
    let srcPort = Math.floor(Math.random() * 64511) + 1024;
    let destPort = [80, 443, 22, 53, 8080][Math.floor(Math.random() * 5)];
    let protocol: 'TCP' | 'UDP' | 'ICMP' | 'HTTP' = 'TCP';
    let size = Math.floor(Math.random() * 1200) + 40;
    let payload = "ACK /index.html";
    let category: IPacket['category'] = 'Normal';
    let risk: IPacket['risk'] = 'low';
    let flaggedRuleId: string | undefined;
    let details: string | undefined = "Normal background transmission";

    // Standard check if source IP is blocked
    const sourceBlocked = blockedIps.has(srcIp);

    if (activeMode === 'ddos') {
      // DDoS Attack Simulator
      srcIp = `172.16.20.${Math.floor(Math.random() * 254) + 1}`;
      destIp = "192.168.1.100";
      destPort = 80;
      protocol = 'TCP';
      size = 64;
      payload = "TCP SYN Flags:[SYN] Seq=14502 Win=1024 Len=0";
      category = 'DDoS SYN Flood';
      risk = 'critical';

      synFloodCounter++;
      const detectionRule = rules.find(r => r.id === "R-101");
      if (detectionRule && detectionRule.enabled) {
        detectionRule.hits++;
        flaggedRuleId = "R-101";
        details = "SYN Flood vector detected. High rate of empty TCP connections.";
        anomalyProcessed++;
      }

      if (config.autoBlockHighRisk) {
        blockedIps.add(srcIp);
      }
    } else if (activeMode === 'sql_injection') {
      // SQL Injection Simulator
      srcIp = "198.51.100.42"; // suspicious external attacker
      destIp = "192.168.1.200"; // corporate app server
      destPort = 8080;
      protocol = 'HTTP';
      size = Math.floor(Math.random() * 200) + 150;

      const sqlPayloads = [
        "GET /api/users?search=' UNION SELECT username, password FROM users --",
        "POST /login HTTP/1.1 {username: 'admin' OR 1=1 --}",
        "GET /items?id=1; DROP TABLE inventory; --",
        "GET /api/v1/profile?id='+OR+lower(name)=lower('admin')"
      ];
      payload = sqlPayloads[Math.floor(Math.random() * sqlPayloads.length)];
      category = 'SQL Injection';
      risk = 'high';

      const detectionRule = rules.find(r => r.id === "R-102");
      if (detectionRule && detectionRule.enabled) {
        detectionRule.hits++;
        flaggedRuleId = "R-102";
        details = "Found prohibited SQL Injection pattern inside request URI/Body.";
        anomalyProcessed++;
      }

      if (config.autoBlockHighRisk) {
        blockedIps.add(srcIp);
      }
    } else if (activeMode === 'brute_force') {
      // SSH Brute Force Simulator
      srcIp = "203.0.113.88"; // suspicious host
      destIp = "192.168.1.100";
      destPort = 22; // SSH
      protocol = 'TCP';
      size = 60;

      const creds = [
        "SSH Logon attempt: root / secret123",
        "SSH Logon attempt: admin / admin",
        "SSH Logon attempt: developer / admin",
        "SSH Logon attempt: support / support"
      ];
      payload = creds[rapidSSHAttempts % creds.length];
      category = 'Brute Force SSH';
      risk = 'high';

      rapidSSHAttempts++;
      const detectionRule = rules.find(r => r.id === "R-103");
      if (detectionRule && detectionRule.enabled && rapidSSHAttempts >= 5) {
        detectionRule.hits++;
        flaggedRuleId = "R-103";
        details = "Brute Force Warning: Exceeded maximum logon rate threshold on port 22.";
        anomalyProcessed++;
      }

      if (config.autoBlockHighRisk && rapidSSHAttempts >= 5) {
        blockedIps.add(srcIp);
      }
    } else if (activeMode === 'port_scan') {
      // Port Scan Simulator
      srcIp = "185.220.101.5";
      destIp = "192.168.1.100";
      protocol = 'TCP';
      size = 52;
      destPort = scanPortIndex;
      payload = `TCP SYN flag probe to port ${destPort}`;
      category = 'Port Scan';
      risk = 'medium';

      scanPortIndex += Math.floor(Math.random() * 5) + 1;
      if (scanPortIndex > 1024) {
        scanPortIndex = 20;
      }

      const detectionRule = rules.find(r => r.id === "R-104");
      if (detectionRule && detectionRule.enabled) {
        detectionRule.hits++;
        flaggedRuleId = "R-104";
        details = "Triggered Port Scanning signature. Sequence of sequential ports probed.";
        anomalyProcessed++;
      }
    } else {
      // Normal simulations, occasional small threats or normal flags
      const isCustomMatched = config.customSignature && payload.toLowerCase().includes(config.customSignature.toLowerCase());
      if (isCustomMatched) {
        payload = `User payload containing signature trigger "${config.customSignature}"`;
        category = 'Malicious Payload';
        risk = 'medium';
        details = "Matched custom regex signature keyword!";
        anomalyProcessed++;
      } else {
        // Just standard packets
        const coin = Math.random();
        if (coin < 0.25) {
          protocol = 'HTTP';
          destPort = 80;
          const endpoints = ["GET /index.html", "GET /api/health", "POST /feedback", "GET /assets/logo.png"];
          payload = `${endpoints[Math.floor(Math.random() * endpoints.length)]} HTTP/1.1`;
        } else if (coin < 0.5) {
          protocol = 'UDP';
          destPort = 53;
          payload = "DNS Query: api.weatherinfo.com. Type: A";
        } else if (coin < 0.6) {
          protocol = 'ICMP';
          destPort = 0;
          payload = "ICMP Echo Request (Ping)";
        } else {
          protocol = 'TCP';
          destPort = 443;
          payload = "TLS Client Hello (SNI: checkout.payment-portal.com)";
        }
      }
    }

    // Apply rule thresholds / scans to normal profile too
    // E.g., ICMP large payload check
    if (protocol === 'ICMP' && size > 1000) {
      const rule = rules.find(r => r.id === "R-105");
      if (rule && rule.enabled) {
        rule.hits++;
        flaggedRuleId = "R-105";
        category = 'Malicious Payload';
        risk = 'medium';
        details = "ICMP diagnostic packet exceeds safe length limitation (> 1000 bytes).";
        anomalyProcessed++;
      }
    }

    // Prepare packet structure
    const p: IPacket = {
      id: `PKT-${Math.floor(100000 + Math.random() * 900000)}`,
      timestamp: timestampStr,
      srcIp,
      srcPort,
      destIp,
      destPort,
      protocol,
      size,
      payload,
      risk: sourceBlocked ? 'high' : risk,
      category: sourceBlocked ? 'Malicious Payload' : category,
      flaggedRuleId,
      details: sourceBlocked ? "Access request from manually blocked host" : details
    };

    // Update historical statistics accumulator
    totalProcessed++;
    totalBytes += size;
    protocolCounts[protocol]++;
    categoryCounts[p.category]++;

    return p;
  }

  // Pre-populate with 40 healthy background packets of history
  for (let i = 0; i < 45; i++) {
    const historicalOffsetSec = Math.floor((45 - i) * 2.5);
    const p = generateSinglePacket('normal');
    p.timestamp = new Date(Date.now() - historicalOffsetSec * 1000).toISOString();
    packetList.push(p);
  }

  // Set Interval for packet generation
  setInterval(() => {
    // Generate packets matching our configuration configuration
    const loopCount = config.simulationMode === 'ddos' ? config.simulationSpeed * 2.5 : config.simulationSpeed;
    const countToGen = Math.max(1, Math.floor(loopCount / 4));

    for (let c = 0; c < countToGen; c++) {
      const p = generateSinglePacket();
      packetList.unshift(p);
      packetsThisSecond++;

      // Keep within capacity limits
      if (packetList.length > maxPackets) {
        packetList.pop();
      }
    }
  }, 1000);

  // Interval to sliding scale seconds rate graph
  setInterval(() => {
    const now = new Date();
    const label = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    recentRates.push({ time: label, rate: packetsThisSecond });
    packetsThisSecond = 0;

    if (recentRates.length > maxHistorySec) {
      recentRates.shift();
    }
  }, 1000);

  // Lazy-load Gemini API Client
  const getGeminiClient = () => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === "MY_GEMINI_API_KEY") {
      return null;
    }
    return new GoogleGenAI({
      apiKey: apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        }
      }
    });
  };

  // API Endpoints
  app.get("/api/packets", (req, res) => {
    res.json(packetList);
  });

  app.post("/api/packets/clear", (req, res) => {
    packetList = [];
    res.json({ message: "Dashboard packets flushed" });
  });

  app.get("/api/config", (req, res) => {
    res.json(config);
  });

  app.post("/api/config", (req, res) => {
    config = { ...config, ...req.body };
    if (config.simulationMode === 'brute_force') {
      rapidSSHAttempts = 0;
    }
    if (config.simulationMode === 'ddos') {
      synFloodCounter = 0;
    }
    res.json({ status: "ok", config });
  });

  app.get("/api/rules", (req, res) => {
    res.json(rules);
  });

  app.post("/api/rules/toggle", (req, res) => {
    const { id } = req.body;
    const rule = rules.find(r => r.id === id);
    if (rule) {
      rule.enabled = !rule.enabled;
      return res.json({ status: "ok", rules });
    }
    res.status(404).json({ error: "Rule not found" });
  });

  app.post("/api/rules/update", (req, res) => {
    const { id, thresholdValue, pattern, severity } = req.body;
    const rule = rules.find(r => r.id === id);
    if (rule) {
      if (thresholdValue !== undefined) rule.thresholdValue = Number(thresholdValue);
      if (pattern !== undefined) rule.pattern = pattern;
      if (severity !== undefined) rule.severity = severity;
      return res.json({ status: "ok", rule, rules });
    }
    res.status(404).json({ error: "Rule not found" });
  });

  app.get("/api/blocked-ips", (req, res) => {
    res.json(Array.from(blockedIps));
  });

  app.post("/api/blocked-ips/add", (req, res) => {
    const { ip } = req.body;
    if (ip && ip.trim()) {
      blockedIps.add(ip.trim());
      return res.json({ status: "ok", blockedIps: Array.from(blockedIps) });
    }
    res.status(400).json({ error: "Invalid IP address" });
  });

  app.post("/api/blocked-ips/remove", (req, res) => {
    const { ip } = req.body;
    if (ip) {
      blockedIps.delete(ip);
      return res.json({ status: "ok", blockedIps: Array.from(blockedIps) });
    }
    res.status(400).json({ error: "Invalid IP address" });
  });

  app.get("/api/stats", (req, res) => {
    // Dynamically summarize metrics
    const protocolsData = Object.entries(protocolCounts).map(([key, value]) => ({
      name: key,
      count: value
    }));

    const threatsData = Object.entries(categoryCounts).map(([key, value]) => ({
      name: key,
      count: value
    }));

    const stats: IDSStats & { recentRates: typeof recentRates; totalProcessed: number; anomalyRate: number } = {
      totalPackets: totalProcessed,
      totalAnomalies: anomalyProcessed,
      blockedIpsCount: blockedIps.size,
      avgPacketSize: totalProcessed > 0 ? Math.round(totalBytes / totalProcessed) : 0,
      protocols: protocolsData,
      threats: threatsData,
      recentRates: recentRates,
      totalProcessed: totalProcessed,
      anomalyRate: totalProcessed > 0 ? Number(((anomalyProcessed / totalProcessed) * 100).toFixed(2)) : 0
    };

    res.json(stats);
  });

  // Smart Gemini Diagnostic Diagnostic Endpoint
  app.post("/api/gemini/analyze", async (req, res) => {
    const { packet } = req.body;
    if (!packet) {
      return res.status(400).json({ error: "No packet data provided" });
    }

    const aiClient = getGeminiClient();
    if (!aiClient) {
      // Mock failure or detailed informative local fallback if key is not configured of a professional standard
      const localDiagnostics: GeminiAnalysisReport = {
        packetId: packet.id,
        threatAssessment: packet.risk === 'normal' || packet.category === 'Normal' ? "None / Safe" : "High Risk Indicators Present",
        threatCategory: packet.category,
        confidenceScore: 88,
        analysisSummary: `This simulation is currently running strictly locally. (To active active AI analytics, configure your GEMINI_API_KEY inside the Secrets panel!). Based on signature heuristical rules: The packet with transaction id ${packet.id} originated from ${packet.srcIp}:${packet.srcPort}, protocol ${packet.protocol}, targeting your port ${packet.destPort}. It has been labeled as ${packet.category}.`,
        signatureMatchDetails: packet.flaggedRuleId ? `Matched defensive heuristic pattern rule: ${packet.flaggedRuleId}` : "None - Flagged via behavioral frequency parameters.",
        payloadInterpretation: `The packet payload contains "${packet.payload}". In standard contexts this may represent ${packet.details || 'background diagnostic heartbeat requests'}.`,
        recommendedMitigation: [
          `Consider applying defensive state rules for IP ${packet.srcIp}`,
          `Add packet source filter rules to drop subsequent connections from this network source`,
          `Validate and escape target application input strings at gateway filters`
        ]
      };
      return res.json({ report: localDiagnostics, apiKeyConfigured: false });
    }

    try {
      const modelName = "gemini-3.5-flash";
      const systemInstruction = `You are a expert cyber security analyst and Network Intrusion Detection (NIDS) engine. 
Analyze the metadata, protocol, and payload of the provided network packet, determine the severe level of risk, interpret what the payload suggests (such as a database vulnerability scanning effort or unauthorized brute-forcing), and compile an analyst report in a strict JSON schema structure.`;

      const prompt = `Please inspect the following packet transmission event and compile a Security Audit Report:
Packet details:
- ID: ${packet.id}
- Time: ${packet.timestamp}
- Network: ${packet.srcIp}:${packet.srcPort} -> ${packet.destIp}:${packet.destPort}
- Protocol: ${packet.protocol} (Format Size: ${packet.size} bytes)
- Payload String: "${packet.payload}"
- Heuristic Tag: ${packet.category}
- Risk Level: ${packet.risk}

Write a comprehensive cyber-security analysis. Use realistic and thorough terms. Make sure to adhere to the requested schema.`;

      const response = await aiClient.models.generateContent({
        model: modelName,
        contents: prompt,
        config: {
          systemInstruction,
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              packetId: { type: Type.STRING, description: "The original packet ID" },
              threatAssessment: { type: Type.STRING, description: "The overall threat evaluation Level (e.g. Critical Exposure, Suspicious Scan, Clean)" },
              threatCategory: { type: Type.STRING, description: "Classification of threat vector" },
              confidenceScore: { type: Type.NUMBER, description: "Confidence score percentage (0-100)" },
              analysisSummary: { type: Type.STRING, description: "Detailed analyst diagnostic explanation" },
              signatureMatchDetails: { type: Type.STRING, description: "In-depth matching pattern trace details" },
              payloadInterpretation: { type: Type.STRING, description: "Interpretation of packet request context and code payloads" },
              recommendedMitigation: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: "Actionable concrete steps to protect the network asset"
              }
            },
            required: [
              "packetId",
              "threatAssessment",
              "threatCategory",
              "confidenceScore",
              "analysisSummary",
              "signatureMatchDetails",
              "payloadInterpretation",
              "recommendedMitigation"
            ]
          }
        }
      });

      const responseText = response.text;
      if (!responseText) {
        throw new Error("Empty response from Gemini engine");
      }

      const report: GeminiAnalysisReport = JSON.parse(responseText.trim());
      res.json({ report, apiKeyConfigured: true });

    } catch (err: any) {
      console.error("Gemini analyzer error:", err);
      res.status(500).json({ error: "Failed to compile AI insights: " + err.message });
    }
  });

  // Client SPA serving configuration for Vite integration
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    // Serve index.html globally as fallback for router
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`IDS Dashboard server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch(err => {
  console.error("Failed to start server error:", err);
});
