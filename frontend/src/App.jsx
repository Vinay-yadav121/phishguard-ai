import { useCallback, useEffect, useState } from "react";
import "./App.css";

const API_URL = (import.meta.env.VITE_API_URL || "").replace(/\/+$/, "");

async function apiRequest(path, options = {}) {
  if (!API_URL) throw new Error("Backend URL is not configured. Set VITE_API_URL in your deployment settings.");
  let response;
  try {
    response = await fetch(`${API_URL}${path}`, {
      ...options,
      headers: { "Content-Type": "application/json", ...options.headers },
    });
  } catch {
    throw new Error("Could not reach the backend. Check that the API is deployed and CORS allows this website.");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.detail || `Request failed (${response.status}).`);
  return data;
}

function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [historyError, setHistoryError] = useState("");

  const loadHistory = useCallback(async () => {
    try {
      const data = await apiRequest("/history");
      setHistory(data);
      setHistoryError("");
    } catch (err) {
      setHistoryError(err.message);
    }
  }, []);

  useEffect(() => { loadHistory(); }, [loadHistory]);

  async function analyzeURL(event) {
    event.preventDefault();
    setLoading(true);
    setError("");
    setResult(null);
    try {
      const data = await apiRequest("/analyze", {
        method: "POST",
        body: JSON.stringify({ url }),
      });
      setResult(data);
      await loadHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function clearHistory() {
    if (!window.confirm("Clear all saved scan history?")) return;
    try {
      await apiRequest("/history", { method: "DELETE" });
      setHistory([]);
      setHistoryError("");
    } catch (err) {
      setHistoryError(err.message);
    }
  }

  const riskClass = result?.result === "Likely Phishing" ? "danger" : result?.result === "Suspicious" ? "warning" : "safe";

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="/" aria-label="PhishGuard AI home"><span className="brand-mark">P</span> PhishGuard <span>AI</span></a>
        <span className="status"><i /> ML scanner</span>
      </header>

      <main className="main-content">
        <section className="hero">
          <div className="eyebrow"><span /> CYBERSECURITY · URL INTELLIGENCE</div>
          <h1>Know before<br /><em>you click.</em></h1>
          <p className="hero-copy">Screen URLs using explainable structural signals. Results are preliminary indicators, not proof that a site is safe or malicious.</p>
        </section>

        <section className="scanner-card">
          <div className="card-heading">
            <div><span className="section-kicker">THREAT ANALYSIS</span><h2>URL security scanner</h2></div>
            <span className="shield">◇</span>
          </div>
          <form onSubmit={analyzeURL}>
            <label htmlFor="url-input">Website URL</label>
            <div className="input-row">
              <input id="url-input" type="text" inputMode="url" autoComplete="url" placeholder="https://example.com" value={url} onChange={(e) => setUrl(e.target.value)} required maxLength={2048} />
              <button type="submit" disabled={loading || !url.trim()}>{loading ? "Analyzing…" : "Analyze URL"} <span>↗</span></button>
            </div>
          </form>
          <p className="privacy-note">Use a URL only. Do not enter passwords or personal information.</p>
          {error && <div className="alert error" role="alert">{error}</div>}

          {result && <section className={`result-panel ${riskClass}`} aria-live="polite">
            <div className="result-top"><div><span className="section-kicker">ANALYSIS RESULT</span><h3>{result.result}</h3></div><div className="risk-score"><strong>{result.risk_score}%</strong><span>model risk score</span></div></div>
            <div className="meter"><span style={{ width: `${Math.min(100, Math.max(0, result.risk_score))}%` }} /></div>
            <div className="metrics"><div><span>Assessment</span><strong>{result.assessment_type || "URL screening"}</strong></div><div><span>Detection method</span><strong>{result.detection_method || "URL indicators"}</strong></div></div>
            <div className="indicators"><h4>URL indicators</h4>{result.reasons.length ? <ul>{result.reasons.map((reason, index) => <li key={index}>{reason}</li>)}</ul> : <p>No heuristic indicators were found in this URL.</p>}</div>
            <p className="analyzed-url"><span>SCANNED URL</span>{result.url}</p>
          </section>}
        </section>

        <section className="history-card">
          <div className="history-heading"><div><span className="section-kicker">RECENT ACTIVITY</span><h2>Scan history</h2></div><button className="clear-button" onClick={clearHistory} disabled={!history.length}>Clear history</button></div>
          {historyError && <p className="history-error">{historyError}</p>}
          {history.length ? <div className="table-wrap"><table><thead><tr><th>URL</th><th>Result</th><th>Risk</th><th>Scanned</th></tr></thead><tbody>{history.map((item) => <tr key={item.id}><td className="url-cell">{item.url}</td><td><span className={`pill ${item.result === "Likely Phishing" ? "pill-danger" : item.result === "Suspicious" ? "pill-warning" : "pill-safe"}`}>{item.result}</span></td><td>{item.risk_score}%</td><td>{new Date(item.scanned_at).toLocaleString()}</td></tr>)}</tbody></table></div> : <p className="empty-state">No scans yet. Analyze a URL to see activity here.</p>}
        </section>

        <p className="disclaimer"><strong>Important:</strong> {result?.notice || "This tool performs preliminary URL screening. A low risk score does not prove a site is safe. It does not visit the submitted URL or verify the live website content. Do not rely on it as your only security control."}</p>
      </main>
      <footer>PhishGuard AI <span>·</span> Machine-learning-assisted phishing URL analysis</footer>
    </div>
  );
}

export default App;
