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
  const [authError, setAuthError] = useState("");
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
      loadHistory();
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

    try {
      const text = await file.text();
      setEmail(text);
      setMessage(`Loaded: ${file.name}. Click Analyze email to scan.`);
    } catch {
      setMessage("Unable to read this EML file.");
    }
  };
  const submitAuth = async event => {
    event.preventDefault();
    setAuthError("");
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
      setAuthError("");
    } catch (error) {
      setAuthError(error.message || "Unable to log in. Please try again.");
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
    setPage("home");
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
    if (!user) return;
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
        onEmail={() => setPage("email")}
        onUrl={() => setPage("url")}
        onProfile={() => { setPage("profile"); loadHistory(); }}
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
            user,
            setPage,
          }}
        />
      )}
      {page === "profile" && user && (
        <ProfilePage user={user} history={history} loadHistory={loadHistory} setPage={setPage} />
      )}
      <AuthModal
        {...{
          authOpen,
          setAuthOpen,
          authError,
          setAuthError,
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
  onEmail,
  onUrl,
  onProfile,
  onAuth,
  onLogout
}) {
  const [toolsOpen, setToolsOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  return <header>
      <button className="brand" onClick={onHome}>
        <ShieldCheck />SpamShield
      </button>
      <nav>
        <button onClick={onHome}>Home</button>
        <div className="tools-menu">
          <button className="tools-trigger" aria-expanded={toolsOpen} aria-haspopup="true" onClick={() => { setToolsOpen(open => !open); setProfileOpen(false); }}>Tools</button>
          {toolsOpen && <div className="tools-dropdown" role="menu">
            <button role="menuitem" onClick={() => { setToolsOpen(false); onEmail(); }}>Email scan</button>
            <button role="menuitem" onClick={() => { setToolsOpen(false); onUrl(); }}>URL scan</button>
          </div>}
        </div>
        {user && <div className="profile-menu">
          <button className="profile-trigger" aria-expanded={profileOpen} aria-haspopup="true" onClick={() => { setProfileOpen(open => !open); setToolsOpen(false); }}>Profile</button>
          {profileOpen && <div className="tools-dropdown" role="menu">
            <button role="menuitem" onClick={() => { setProfileOpen(false); onProfile(); }}>My profile</button>
            <button role="menuitem" onClick={() => { setProfileOpen(false); onLogout(); }}><LogOut size={14} /> Log out</button>
          </div>}
        </div>}
      </nav>
      {!user && <button className="account-button" onClick={onAuth}>Log in / Register</button>}
    </header>;
}
function ProfilePage({ user, history, loadHistory, setPage }) {
  return <main className="profile-page">
    <button className="back" onClick={() => setPage("home")}>← Back to home</button>
    <section className="profile-card">
      <span className="issue">YOUR ACCOUNT</span>
      <h1>Profile</h1>
      <div className="profile-details">
        <p><strong>Name</strong><span>{user.name}</span></p>
        <p><strong>Email</strong><span>{user.email}</span></p>
      </div>
    </section>
    <section className="profile-card profile-history">
      <div className="history-title">
        <History size={19} />
        <h2>Scan history</h2>
        <button className="text-link" onClick={loadHistory}>Refresh history</button>
      </div>
      {history.length ? history.map(item => <article className="profile-scan" key={item.id}>
        <div>
          <span className="pill">{(item.scan_type || "email").toUpperCase()} SCAN</span>
          <strong className={`risk ${item.risk_level.toLowerCase()}`}>{item.risk_level} risk</strong>
          <h3>{item.prediction}</h3>
          <p>{item.content_preview}</p>
          <small>{new Date(item.created_at).toLocaleString()}</small>
        </div>
        <div className="profile-probability">
          <span>Phishing {item.phishing_probability}%</span>
          <span>Legitimate {item.legitimate_probability}%</span>
        </div>
      </article>) : <p className="empty-history">No saved scans yet. Your email scans will appear here when you analyze them while logged in.</p>}
    </section>
  </main>;
}
function Home({
  setPage
}) {
  return (
    <main>
      <section className="editorial-hero">
        <div className="hero-image">
          <div className="image-mark">
            <ShieldCheck size={54} />
            <span>
              SPAM
              <br />
              SHIELD
            </span>
          </div>
          <p>
            Stay alert
            <br />
            Stay protected
          </p>
        </div>
        <div className="hero-copy">
          <span className="issue">AI SECURITY ·</span>
          <h1>Browse safely ·</h1>
          <p>
            Understand suspicious emails and links before they take you
            somewhere unsafe.
          </p>
          <button className="tomato-button" onClick={() => setPage("email")}>
            Scan an email <ArrowRight size={16} />
          </button>
        </div>
      </section>
      <section id="tools" className="tool-intro">
        <div>
          <span className="issue">THE SECURITY DESK</span>
          <h2>Pick a check.</h2>
        </div>
        <p>
          Simple, clear threat checks that help you decide before you click,
          reply, or share information.
        </p>
      </section>
      <section className="tool-grid">
        <Tool
          icon={<Mail />}
          title="Email scan"
          note="Available now"
          action="Check email"
          onClick={() => setPage("email")}
        />
        <Tool
          icon={<Link2 />}
          title="URL scan"
          note="Available now"
          action="Check a link"
          onClick={() => setPage("url")}
        />
      </section>
      <section className="bottom-note">
        <History />
        <div>
          <h2>Security starts with awareness.</h2>
          <p>Take a moment to assess suspicious content before acting on it.</p>
        </div>
      </section>
    </main>
  );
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
                user,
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
  user,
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
  downloadReport,
  user
}) {
  return <section className="result">
{user && <button className="text-link" onClick={downloadReport}>
<Download size={15} /> Download report</button>
}
<h2>{result.prediction} · {result.risk_level} risk</h2>
<div className="bars">
<label>
<span>Legitimate probability</span>
<strong>{result.legitimate_probability}%</strong>
<i><span className="sage-fill" style={{width: `${result.legitimate_probability}%`}} /></i>
</label>
<label>
<span>Phishing probability</span>
<strong>{result.phishing_probability}%</strong>
<i><span style={{width: `${result.phishing_probability}%`}} /></i>
</label>
</div>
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
function DetailedHistoryList({ history, loadHistory }) {
  return <section className="history">
    <div className="history-title">
      <History size={19} />
      <h2>Scan history</h2>
      <button className="text-link" onClick={loadHistory}>Refresh history</button>
    </div>
    {history.length ? history.map(item => <article className="history-item" key={item.id}>
      <div className="history-content">
        <span className="pill">{(item.scan_type || "email").toUpperCase()} SCAN</span>
        <strong className={`risk ${item.risk_level.toLowerCase()}`}>{item.risk_level} risk</strong>
        <h3>{item.prediction}</h3>
        <p>{item.content_preview}</p>
        <small>{new Date(item.created_at).toLocaleString()}</small>
      </div>
      <div className="history-probability">
        <span>Phishing: {item.phishing_probability}%</span>
        <span>Legitimate: {item.legitimate_probability}%</span>
      </div>
    </article>) : <p className="empty-history">No saved scans yet. Scans you run while logged in will appear here.</p>}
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
  authError,
  setAuthError,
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
<button type="button" className="close" onClick={() => { setAuthOpen(false); setAuthError(""); }}>
<X />
</button>
<h2>{authMode === "login" ? "Welcome back" : "Create account"}
</h2>{authMode === "register" && <input placeholder="Your name" required value={credentials.name} onChange={e => setCredentials({
        ...credentials,
        name: e.target.value
      })} />}
<input type="email" placeholder="Email address" required value={credentials.email} onChange={e => { setAuthError(""); setCredentials({
        ...credentials,
        email: e.target.value
      }); }} />
<input type="password" minLength="8" placeholder="Password" required value={credentials.password} onChange={e => { setAuthError(""); setCredentials({
        ...credentials,
        password: e.target.value
      }); }} />
<button className="tomato-button full" disabled={loading}>{authMode === "login" ? "Log in" : "Create account"}
</button>
{authError && <p className="auth-error" role="alert">{authError}</p>}
<button type="button" className="text-link" onClick={() => { setAuthError(""); setAuthMode(authMode === "login" ? "register" : "login"); }}>Switch to {authMode === "login" ? "register" : "login"}
</button>
</form>
</div>;
}
