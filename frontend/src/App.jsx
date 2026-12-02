import { useEffect, useState } from "react";
import { ArrowRight, Download, History, Link2, LogOut, Mail, ScanLine, ShieldCheck, ThumbsDown, ThumbsUp, Upload, X } from "lucide-react";
import "./styles/app.css";
const API = "http://127.0.0.1:8000";
const authHeaders = token => token ? {
  Authorization: `Bearer ${token}`
} : {};
export default function App() {
  const [page, setPage] = useState("home");
  const [email, setEmail] = useState("");
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [urlResult, setUrlResult] = useState(null);
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [token, setToken] = useState(localStorage.getItem("spamshield-token") || "");
  const [user, setUser] = useState(null);
  const [uploadedFile, setUploadedFile] = useState(null);
  const [history, setHistory] = useState([]);
  const [authOpen, setAuthOpen] = useState(false);
  const [authMode, setAuthMode] = useState("login");
  const [credentials, setCredentials] = useState({
    name: "",
    email: "",
    password: ""
  });
  useEffect(() => {
    if (!token) return;
    fetch(`${API}/auth/me`, {
      headers: authHeaders(token)
    }).then(response => response.ok ? response.json() : Promise.reject()).then(setUser).catch(() => {
      localStorage.removeItem("spamshield-token");
      setToken("");
    });
  }, [token]);
  const loadHistory = async () => {
    if (!token) return;
    const response = await fetch(`${API}/scans`, {
      headers: authHeaders(token)
    });
    if (response.ok) setHistory(await response.json());
  };
  const analyzeEmail = async () => {
    if (!email.trim()) {
      setMessage("Please paste an email or upload a file first.");
      return;
    }

    setLoading(true);
    setMessage("");
    setResult(null);

    try {
      let response;

      if (uploadedFile && uploadedFile.name.toLowerCase().endsWith(".eml")) {
        const formData = new FormData();
        formData.append("file", uploadedFile);

        response = await fetch(`${API}/predict-eml`, {
          method: "POST",
          headers: authHeaders(token),
          body: formData,
        });
      } else {
        response = await fetch(`${API}/predict`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...authHeaders(token),
          },
          body: JSON.stringify({ email: email.trim() }),
        });
      }

      const data = await response.json();

      if (!response.ok) {
        const detail = data.detail;
        const errorMessage =
          typeof detail === "string"
            ? detail
            : Array.isArray(detail)
              ? detail
                  .map((item) => item.msg || JSON.stringify(item))
                  .join(", ")
              : JSON.stringify(detail);

        throw new Error(errorMessage || "Email analysis failed.");
      }

      setResult(data);
      setMessage("Email analyzed successfully.");

      loadHistory();
    } catch (error) {
      setMessage(error.message || "Could not reach the API.");
    } finally {
      setLoading(false);
    }
  };

  const analyzeURL = async () => {
    if (!url.trim()) {
      return setMessage("Please paste a URL first.");
    }

    setLoading(true);
    setMessage("");
    setUrlResult(null);

    try {
      const response = await fetch(`${API}/predict-url`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(token),
        },
        body: JSON.stringify({
          url: url.trim(),
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "URL analysis failed.");
      }

      setUrlResult(data);
    } catch (error) {
      setMessage(error.message || "Could not reach the API.");
    } finally {
      setLoading(false);
    }
  };
  
  const uploadEmail = async (event) => {
    const file = event.target.files?.[0];
    event.target.value = "";

    if (!file) return;

    if (!/\.(txt|eml)$/i.test(file.name)) {
      return setMessage("Please upload a .txt or .eml file.");
    }

    if (file.size > 1024 * 1024) {
      return setMessage("File size must be less than 1 MB.");
    }

    setMessage("");
    setResult(null);
    setUploadedFile(file);

    if (/\.txt$/i.test(file.name)) {
      try {
        const text = await file.text();

        setEmail(text);
        setMessage(`Loaded: ${file.name}. Click Analyze email to scan.`);
      } catch {
        setMessage("Unable to read this TXT file.");
      }

      return;
    }

    setLoading(true);

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await fetch(`${API}/predict-eml`, {
        method: "POST",
        headers: authHeaders(token),
        body: formData,
      });

      const data = await response.json();

      if (!response.ok) {
        const detail = data.detail;
        throw new Error(
          typeof detail === "string" ? detail : JSON.stringify(detail),
        );
      }

      setResult(data);
      setEmail(`Subject: ${data.subject || ""}\nFrom: ${data.sender || ""}`);
      setMessage(`Analyzed: ${file.name}`);
      loadHistory();
    } catch (error) {
      setMessage(error.message || "Unable to analyze this EML file.");
    } finally {
      setLoading(false);
    }
  };
  const submitAuth = async event => {
    event.preventDefault();
    setLoading(true);
    try {
      const body = authMode === "register" ? credentials : {
        email: credentials.email,
        password: credentials.password
      };
      const response = await fetch(`${API}/auth/${authMode}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(body)
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail);
      localStorage.setItem("spamshield-token", data.token);
      setToken(data.token);
      setUser(data.user);
      setAuthOpen(false);
    } catch (error) {
      setMessage(error.message);
    } finally {
      setLoading(false);
    }
  };
  const logout = async () => {
    await fetch(`${API}/auth/logout`, {
      method: "POST",
      headers: authHeaders(token)
    });
    localStorage.removeItem("spamshield-token");
    setToken("");
    setUser(null);
    setHistory([]);
  };
  const feedback = async value => {
    if (!result?.scan_id) return setMessage("Log in to save feedback.");
    await fetch(`${API}/scans/${result.scan_id}/feedback`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(token)
      },
      body: JSON.stringify({
        feedback: value
      })
    });
    setResult({
      ...result,
      feedback: value
    });
    loadHistory();
  };
  const downloadReport = () => {
    const blob = new Blob([JSON.stringify({
      scanned_at: new Date(),
      result
    }, null, 2)], {
      type: "application/json"
    });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "spamshield-report.json";
    link.click();
    URL.revokeObjectURL(link.href);
  };
  return (
    <>
      <Header
        user={user}
        onHome={() => setPage("home")}
        onAuth={() => setAuthOpen(true)}
        onLogout={logout}
      />
      {page === "home" && <Home setPage={setPage} />}
      {page === "email" && (
        <EmailPage
          {...{
            email,
            setEmail,
            uploadEmail,
            analyzeEmail,
            loading,
            message,
            result,
            feedback,
            downloadReport,
            setUploadedFile,
            user,
            history,
            loadHistory,
            setPage,
            setResult,
            setMessage,
          }}
        />
      )}
      {page === "url" && (
        <UrlPage
          {...{
            url,
            setUrl,
            message,
            setMessage,
            analyzeURL,
            loading,
            urlResult,
            setUrlResult,
            setPage,
          }}
        />
      )}
      <AuthModal
        {...{
          authOpen,
          setAuthOpen,
          authMode,
          setAuthMode,
          credentials,
          setCredentials,
          submitAuth,
          loading,
        }}
      />
    </>
  );
}
function Header({
  user,
  onHome,
  onAuth,
  onLogout
}) {
  const goToTools = () => {
    onHome();
    window.setTimeout(() => document.getElementById("tools")?.scrollIntoView({
      behavior: "smooth"
    }), 0);
  };
  return <header>
      <button className="brand" onClick={onHome}>
        <ShieldCheck />SpamShield
      </button>
      <nav>
        <button onClick={onHome}>Home</button>
        <button onClick={goToTools}>Tools</button>
      </nav>
      {user ? <button className="account-button" onClick={onLogout}>
          <LogOut size={14} /> Log out
        </button> : <button className="account-button" onClick={onAuth}>Log in / Register</button>}
    </header>;
}
function Home({
  setPage
}) {
  return <main>
    <section className="editorial-hero">
      <div className="hero-image">
<div className="image-mark">
<ShieldCheck size={54} />
<span>SPAM<br />SHIELD</span>
</div>
<p>Stay alert<br />Stay protected</p>
</div>
      <div className="hero-copy">
<span className="issue">AI SECURITY ·</span>
<h1>Browse safely ·</h1>
<p>Understand suspicious emails and links before they take you somewhere unsafe.</p>
<button className="tomato-button" onClick={() => setPage("email")}>Scan an email <ArrowRight size={16} />
</button>
</div>
    </section>
    <section id="tools" className="tool-intro">
      <div>
<span className="issue">THE SECURITY DESK</span>
<h2>Pick a check.</h2>
</div>
      <p>Simple, clear threat checks that help you decide before you click, reply, or share information.</p>
    </section>
    <section className="tool-grid">
<Tool icon={<Mail />} title="Email scan" note="Available now" action="Check email" onClick={() => setPage("email")} />
<Tool icon={<Link2 />} title="URL scan" note="Ready for model" action="Check a link" onClick={() => setPage("url")} />
</section>
    <section className="bottom-note">
<History />
<div>
<h2>Security starts with awareness.</h2>
<p>Take a moment to assess suspicious content before acting on it.</p>
</div>
</section>
  </main>;
}
function Tool({
  icon,
  title,
  note,
  action,
  onClick
}) {
  return <article className="tool">
      <div className="tool-art">{icon}
</div>
      <span className="pill">{note}
</span>
      <h3>{title}
</h3>
      <p>Simple, clear security checks before you click, reply, or share information.</p>
      <button className="text-link" onClick={onClick}>
        {action}
<ArrowRight size={16} />
      </button>
    </article>;
}
function EmailPage(props) {
  const {
    email,
    setEmail,
    uploadEmail,
    analyzeEmail,
    loading,
    message,
    result,
    feedback,
    downloadReport,
    setUploadedFile,
    user,
    history,
    loadHistory,
    setResult,
    setMessage,
    setPage,
  } = props;
  return (
    <main className="checker-page">
      <button className="back" onClick={() => setPage("home")}>
        ← Back to home
      </button>
      <div className="checker-layout">
        <section className="checker-card">
          <span className="issue">EMAIL CHECK</span>
          <h1>
            Read between
            <br />
            the lines.
          </h1>
          <p>Paste email content, or upload a TXT / EML file.</p>
          <textarea
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
              setUploadedFile(null);
              setResult(null);
              setMessage("");
            }}
            placeholder="Paste the email content here..."
          />
          <label className="upload-button">
            <Upload size={16} /> Upload TXT or EML
            <input
              type="file"
              accept=".txt,.eml,text/plain,message/rfc822"
              onChange={uploadEmail}
            />
          </label>
          <button
            className="tomato-button full"
            disabled={loading}
            onClick={analyzeEmail}
          >
            <ScanLine size={17} />
            {loading ? "Analyzing..." : "Analyze email"}
          </button>
          {message && <p className="message">{message}</p>}
          {result && (
            <Result
              {...{
                result,
                feedback,
                downloadReport,
              }}
            />
          )}
        </section>
        <aside className="checker-aside">
          <Mail />
          <h2>Check before you trust.</h2>
          <p>
            Analyze suspicious emails for phishing patterns and potential
            threats. Paste text or upload a file for a quick security check.
          </p>
          <p>
            {user
              ? "Your scan is saved to your account."
              : "Log in to save results and feedback."}
          </p>
        </aside>
      </div>
      {user && (
        <HistoryList
          {...{
            history,
            loadHistory,
          }}
        />
      )}
    </main>
  );
}
function UrlPage({
  url,
  setUrl,
  message,
  setMessage,
  analyzeURL,
  loading,
  urlResult,
  setUrlResult,
  setPage,
}) {
  return (
    <main className="checker-page">
      <button className="back" onClick={() => setPage("home")}>
        ← Back to home
      </button>

      <div className="checker-layout">
        <section className="checker-card">
          <span className="issue">URL CHECK</span>

          <h1>
            Pause before
            <br />
            you follow.
          </h1>

          <p>
            Paste a website link to check whether it appears legitimate or
            suspicious.
          </p>

          <input
            className="url-input"
            value={url}
            onChange={(event) => {
              setUrl(event.target.value);
              setUrlResult(null);
              setMessage("");
            }}
            placeholder="https://example.com"
          />

          <button
            className="tomato-button full"
            disabled={loading}
            onClick={analyzeURL}
          >
            <ScanLine size={17} />
            {loading ? "Analyzing URL..." : "Analyze URL"}
          </button>

          {message && <p className="message">{message}</p>}

          {urlResult && (
            <section className={`result ${urlResult.risk_level.toLowerCase()}`}>
              <div className="result-top">
                <span className="issue">SCAN RESULT</span>
                <span className="risk">{urlResult.risk_level} Risk</span>
              </div>

              <h2>{urlResult.prediction}</h2>

              <div className="bars">
                <label>
                  <span>Legitimate</span>
                  <strong>{urlResult.legitimate_probability}%</strong>
                  <i>
                    <span
                      className="sage-fill"
                      style={{
                        width: `${urlResult.legitimate_probability}%`,
                      }}
                    />
                  </i>
                </label>

                <label>
                  <span>Phishing</span>
                  <strong>{urlResult.phishing_probability}%</strong>
                  <i>
                    <span
                      style={{
                        width: `${urlResult.phishing_probability}%`,
                      }}
                    />
                  </i>
                </label>
              </div>

              <p>
                This result is generated by the machine learning model and is
                not a guarantee that the website is safe.
              </p>
            </section>
          )}
        </section>

        <aside className="checker-aside url-aside">
          <Link2 />
          <h2>Link awareness.</h2>
          <span className="pill">URL MODEL ACTIVE</span>
          <p>
            Check a link before opening it. SpamShield analyzes URL patterns
            without visiting the website.
          </p>
        </aside>
      </div>
    </main>
  );
}
function Result({
  result,
  feedback,
  downloadReport
}) {
  return <section className="result">
<button className="text-link" onClick={downloadReport}>
<Download size={15} /> Download report</button>
<h2>{result.prediction} · {result.risk_level} risk</h2>
<p>Phishing probability: {result.phishing_probability}%</p>
<h3>What we noticed</h3>
<ul>{result.reasons.map(reason => <li key={reason}>{reason}
</li>)}
</ul>
{/* <div className="feedback">
<button onClick={() => feedback("correct")}>
<ThumbsUp size={15} /> Yes</button>
<button onClick={() => feedback("incorrect")}>
<ThumbsDown size={15} /> No</button>
</div> */}
</section>;
}
function HistoryList({
  history,
  loadHistory
}) {
  return <section className="history">
<button className="text-link" onClick={loadHistory}>
<History size={15} /> Refresh history</button>{history.map(item => <p key={item.id}>{item.prediction} — {item.risk_level} risk</p>)}
</section>;
}
function AuthModal({
  authOpen,
  setAuthOpen,
  authMode,
  setAuthMode,
  credentials,
  setCredentials,
  submitAuth,
  loading
}) {
  if (!authOpen) return null;
  return <div className="modal-wrap">
<form className="modal" onSubmit={submitAuth}>
<button type="button" className="close" onClick={() => setAuthOpen(false)}>
<X />
</button>
<h2>{authMode === "login" ? "Welcome back" : "Create account"}
</h2>{authMode === "register" && <input placeholder="Your name" required value={credentials.name} onChange={e => setCredentials({
        ...credentials,
        name: e.target.value
      })} />}
<input type="email" placeholder="Email address" required value={credentials.email} onChange={e => setCredentials({
        ...credentials,
        email: e.target.value
      })} />
<input type="password" minLength="8" placeholder="Password" required value={credentials.password} onChange={e => setCredentials({
        ...credentials,
        password: e.target.value
      })} />
<button className="tomato-button full" disabled={loading}>{authMode === "login" ? "Log in" : "Create account"}
</button>
<button type="button" className="text-link" onClick={() => setAuthMode(authMode === "login" ? "register" : "login")}>Switch to {authMode === "login" ? "register" : "login"}
</button>
</form>
</div>;
}
