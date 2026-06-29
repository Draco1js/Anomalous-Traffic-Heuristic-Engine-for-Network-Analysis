import React from "react";
import { createRoot } from "react-dom/client";
import { Activity, UploadCloud } from "lucide-react";
import "./style.css";

function App() {
  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <h1>Anomaly Detection Engine</h1>
          <p>PCAP analysis first, live Zeek input-ready architecture.</p>
        </div>
        <Activity aria-hidden="true" />
      </header>

      <section className="panel">
        <div>
          <h2>Upload PCAP</h2>
          <p>Submit a `.pcap` or `.pcapng` file to start Zeek extraction and anomaly scoring.</p>
        </div>
        <button type="button">
          <UploadCloud aria-hidden="true" />
          Select file
        </button>
      </section>
    </main>
  );
}

createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
