import React, { useEffect, useState, useRef } from 'react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { Shield, Activity, Lock, AlertTriangle, Globe, Terminal } from 'lucide-react';
import './App.css';

const API_URL = "http://localhost:8000";
const WS_URL = "ws://localhost:8000/ws";

function App() {
  const [packets, setPackets] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState({ total_packets: 0, protocols: [] });
  const [connected, setConnected] = useState(false);
  const ws = useRef(null);

  useEffect(() => {
    fetchStats();
    connectWebSocket();

    return () => {
      if (ws.current) ws.current.close();
    }
  }, []);

  const fetchStats = async () => {
    try {
      const res = await fetch(`${API_URL}/api/stats`);
      const data = await res.json();
      setStats(data);
    } catch (e) {
      console.error("Failed to fetch stats", e);
    }
  };

  const connectWebSocket = () => {
    ws.current = new WebSocket(WS_URL);

    ws.current.onopen = () => {
      setConnected(true);
      console.log("WebSocket Connected");
    };

    ws.current.onmessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.type === 'packet') {
        setPackets(prev => [message.data, ...prev].slice(0, 50)); // Keep last 50
        setStats(prev => ({ ...prev, total_packets: prev.total_packets + 1 }));
      } else if (message.type === 'alert') {
        setAlerts(prev => [message.data, ...prev]);
      }
    };

    ws.current.onclose = () => {
      setConnected(false);
      setTimeout(connectWebSocket, 3000); // Reconnect
    };
  };

  return (
    <div className="dashboard-container">
      <header className="header">
        <div className="logo">
          <Shield color="var(--accent-color)" size={32} />
          <h1>NetPulse <span className="highlight">SNIFFER</span></h1>
        </div>
        <div className={`status ${connected ? 'online' : 'offline'}`}>
          <Activity size={18} />
          {connected ? "SYSTEM ONLINE" : "DISCONNECTED"}
        </div>
      </header>

      <main className="grid-layout">
        <section className="card stats-card">
          <div className="card-header">
            <Globe size={20} />
            <h2>Traffic Overview</h2>
          </div>
          <div className="stats-value">
            <span className="label">TOTAL PACKETS</span>
            <span className="value">{stats.total_packets}</span>
          </div>
          {/* Simple Chart Visualization of recent activity volume could go here */}
        </section>

        <section className="card stats-card">
          <div className="card-header">
            <Terminal size={20} />
            <h2>Protocols</h2>
          </div>
          <div className="protocol-list">
            {stats.protocols.map((p) => (
              <div key={p.name} className="protocol-item">
                <span>{p.name}</span>
                <div className="bar-container">
                  <div className="bar" style={{ width: `${Math.min(p.value, 100)}%` }}></div>
                </div>
                <span>{p.value}</span>
              </div>
            ))}
          </div>
        </section>

        <section className="card alerts-section">
          <div className="card-header warning">
            <AlertTriangle size={20} />
            <h2>Security Alerts</h2>
          </div>
          <div className="feed alerts-feed">
            {alerts.length === 0 ? <div className="empty">No Threats Detected</div> :
              alerts.map((alert, i) => (
                <div key={i} className={`alert-item ${alert.severity.toLowerCase()}`}>
                  <span className="timestamp">{new Date(alert.timestamp).toLocaleTimeString()}</span>
                  <span className="severity">[{alert.severity}]</span>
                  <span className="message">{alert.message}</span>
                  <span className="source">{alert.source}</span>
                </div>
              ))
            }
          </div>
        </section>

        <section className="card packet-feed-section">
          <div className="card-header">
            <Activity size={20} />
            <h2>Live Packet Feed</h2>
          </div>
          <div className="feed packet-feed">
            <div className="feed-header">
              <span>TIME</span>
              <span>SRC</span>
              <span>DST</span>
              <span>PROTO</span>
              <span>INFO</span>
            </div>
            {packets.map((pkt, i) => (
              <div key={i} className="feed-row">
                <span>{new Date(pkt.timestamp).toLocaleTimeString()}</span>
                <span>{pkt.src_ip}</span>
                <span>{pkt.dst_ip}</span>
                <span className={`proto ${pkt.protocol}`}>{pkt.protocol}</span>
                <span className="summary">{pkt.summary.slice(0, 50)}...</span>
              </div>
            ))}
          </div>
        </section>
      </main>
    </div>
  );
}

export default App;
