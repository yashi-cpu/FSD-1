import React, { useState, useEffect, useCallback } from 'react';

export default function AiFixModal({ isOpen, threat, onClose, showToast }) {
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);
  const [geminiKey, setGeminiKey] = useState(() => localStorage.getItem('GEMINI_API_KEY') || '');
  const [showKeyInput, setShowKeyInput] = useState(false);
  const [keyDraft, setKeyDraft] = useState('');

  // AI response state
  const [fixExplanation, setFixExplanation] = useState('');
  const [fixCode, setFixCode] = useState('');
  const [fixRecommendation, setFixRecommendation] = useState('');
  const [provider, setProvider] = useState('SOC-AI Engine');

  const fetchRemediation = useCallback(async (currentThreat, activeKey) => {
    if (!currentThreat) return;
    setLoading(true);
    setCopied(false);

    const isSample = currentThreat === 'sample-threat';
    const fallbackTitle = isSample ? 'SQL Injection' : currentThreat.title || currentThreat.type || 'Vulnerability';
    const fallbackExplanation = isSample
      ? 'Untrusted input directly reaches dynamic string concatenation in the query builder. Use parameterized queries with placeholder bindings (? or $1) to prevent SQL Injection.'
      : currentThreat.fix_explanation || currentThreat.remediation?.explanation || currentThreat.description || 'AI-analyzed vulnerability remediation.';
    const fallbackCode = isSample
      ? `// SECURE: Parameterized Query with Prepared Statements\nconst query = 'SELECT id, username, email FROM users WHERE id = ?';\nconst [rows] = await db.execute(query, [userId]);`
      : currentThreat.fixed_code || currentThreat.fix_code || currentThreat.remediation?.fixed_code || '// Secure implementation\n// Parameterize input and apply validation.';
    const fallbackRec = 'Apply defense-in-depth and strict input validation boundaries.';

    try {
      const payload = {
        finding_id: currentThreat.id || 'threat-1',
        type: currentThreat.type || 'Vulnerability',
        title: currentThreat.title || fallbackTitle,
        cwe: currentThreat.cwe || '',
        severity: currentThreat.severity || 'HIGH',
        code_snippet: currentThreat.codeSnippet || currentThreat.code_snippet || '',
        description: currentThreat.description || '',
        api_key: activeKey || geminiKey || ''
      };

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 12000);

      const res = await fetch('http://localhost:8000/api/ai/remediate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: controller.signal
      });
      clearTimeout(timeout);

      if (res.ok) {
        const data = await res.json();
        setFixExplanation(data.explanation || fallbackExplanation);
        setFixCode(data.remediation_code || fallbackCode);
        setFixRecommendation(data.recommendation || fallbackRec);
        setProvider(data.provider || (activeKey ? 'Google Gemini AI' : 'SOC-AI Engine'));
        return;
      }
    } catch (err) {
      console.warn('[AiFixModal] Backend request failed, using local rules:', err);
    }

    // Fallback if backend offline
    setFixExplanation(fallbackExplanation);
    setFixCode(fallbackCode);
    setFixRecommendation(fallbackRec);
    setProvider('SOC-AI Curated Rules');
    setLoading(false);
  }, [geminiKey]);

  useEffect(() => {
    if (isOpen && threat) {
      fetchRemediation(threat, geminiKey).finally(() => setLoading(false));
    }
  }, [isOpen, threat, fetchRemediation, geminiKey]);

  if (!isOpen || !threat) return null;

  const isSample = threat === 'sample-threat';
  const title = isSample
    ? 'SQL Injection Remediation'
    : threat.title || threat.type || 'AI Security Remediation';

  const handleCopy = () => {
    navigator.clipboard.writeText(fixCode).then(() => {
      setCopied(true);
      if (showToast) {
        showToast('📋 Copied to Clipboard', 'Secure code patch ready to paste.');
      }
      setTimeout(() => setCopied(false), 2000);
    });
  };

  const handleSaveKey = (e) => {
    e.preventDefault();
    const clean = keyDraft.trim();
    if (clean) {
      localStorage.setItem('GEMINI_API_KEY', clean);
      setGeminiKey(clean);
      setShowKeyInput(false);
      setKeyDraft('');
      if (showToast) {
        showToast('🔑 Gemini API Key Saved', 'Generating real-time remediation with Google Gemini...', 3000);
      }
      fetchRemediation(threat, clean).finally(() => setLoading(false));
    }
  };

  const handleClearKey = () => {
    localStorage.removeItem('GEMINI_API_KEY');
    setGeminiKey('');
    setShowKeyInput(false);
    if (showToast) {
      showToast('Key Cleared', 'Using SOC-AI local security heuristics.', 2000);
    }
    fetchRemediation(threat, '').finally(() => setLoading(false));
  };

  return (
    <div
      className="fixed inset-0 bg-black/85 backdrop-blur-md z-50 flex items-center justify-center p-6 animate-fadeIn"
      onClick={onClose}
    >
      <div
        className="feature-card rounded-[28px] max-w-3xl w-full p-8 border border-green-400/30 max-h-[90vh] overflow-y-auto relative shadow-2xl space-y-6"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          onClick={onClose}
          type="button"
          className="absolute top-6 right-6 w-8 h-8 rounded-full bg-white/10 text-white flex items-center justify-center text-sm hover:bg-white/20 transition-colors"
          title="Close"
        >
          ✕
        </button>

        {/* HEADER BAR */}
        <div className="flex flex-wrap items-center justify-between gap-4 pr-10">
          <div className="flex items-center gap-3 text-xs font-mono green">
            <span className="w-2.5 h-2.5 rounded-full bg-[#7cff9b] animate-ping" />
            <span className="font-semibold tracking-wider">AI REMEDIATION & CODE FIX</span>
            <span className="text-[10px] px-2.5 py-0.5 rounded-full border border-green-400/30 bg-green-500/10 text-green-300">
              {provider.includes('Gemini') ? '✨ POWERED BY GEMINI' : provider}
            </span>
          </div>

          {/* GEMINI KEY BUTTON */}
          <button
            onClick={() => setShowKeyInput((prev) => !prev)}
            type="button"
            className="text-[11px] font-mono text-white/50 hover:text-white flex items-center gap-1.5 px-3 py-1 rounded-full border border-white/10 hover:border-green-400/30 transition-all bg-white/5"
            title="Configure Gemini API Key"
          >
            <span>🔑</span>
            <span>{geminiKey ? 'Gemini Key Configured' : 'Set Gemini API Key'}</span>
          </button>
        </div>

        {/* OPTIONAL GEMINI KEY INPUT POPDOWN */}
        {showKeyInput && (
          <form onSubmit={handleSaveKey} className="p-4 rounded-xl bg-black/60 border border-green-400/20 font-mono text-xs space-y-3 animate-fadeIn">
            <div className="flex justify-between items-center text-white/60">
              <span>Google Gemini API Key (Stored securely in local browser storage):</span>
              {geminiKey && (
                <button type="button" onClick={handleClearKey} className="text-red-400 hover:text-red-300">
                  Clear Key
                </button>
              )}
            </div>
            <div className="flex gap-2">
              <input
                type="password"
                value={keyDraft}
                onChange={(e) => setKeyDraft(e.target.value)}
                placeholder={geminiKey ? "••••••••••••••••••••••••" : "Paste your Gemini API key (AIzaSy...)"}
                className="flex-1 bg-black/80 border border-white/20 rounded-lg px-3 py-1.5 text-white placeholder:text-white/30 focus:border-green-400 focus:outline-none"
              />
              <button
                type="submit"
                className="px-4 py-1.5 rounded-lg bg-[#7cff9b] text-black font-semibold hover:bg-green-300 transition-colors"
              >
                Save & Run
              </button>
            </div>
          </form>
        )}

        <div>
          <h3 className="text-2xl font-light text-white">
            {title}
          </h3>
          {threat.cwe && (
            <span className="inline-block mt-1 font-mono text-xs text-white/40 border border-white/10 px-2 py-0.5 rounded">
              {threat.cwe}
            </span>
          )}
        </div>

        {loading ? (
          <div className="text-center py-16">
            <div className="w-12 h-12 mx-auto rounded-full border-2 border-green-400/30 border-t-green-400 animate-spin mb-4" />
            <p className="text-sm font-mono text-white/50">
              {geminiKey ? 'Contacting Google Gemini for live code patch...' : 'Generating security remediation patch...'}
            </p>
          </div>
        ) : (
          <div className="space-y-6">
            {/* EXPLANATION */}
            <div>
              <h4 className="text-xs font-mono text-white/40 mb-2">
                EXPLANATION & REMEDIATION STRATEGY
              </h4>
              <p className="text-sm text-white/80 leading-relaxed font-sans">
                {fixExplanation}
              </p>
            </div>

            {/* REMEDIATED SOURCE CODE */}
            <div>
              <div className="flex justify-between items-center mb-2">
                <h4 className="text-xs font-mono text-white/40">
                  REMEDIATED SOURCE CODE
                </h4>
                <button
                  type="button"
                  onClick={handleCopy}
                  className="text-xs font-mono text-green-300 hover:text-green-200 transition-colors px-3 py-1 rounded bg-green-400/10 border border-green-400/20 flex items-center gap-1.5"
                >
                  <span>{copied ? '✓ COPIED!' : '📋 COPY FIX'}</span>
                </button>
              </div>

              <pre className="bg-black/70 border border-green-400/20 rounded-xl p-5 text-xs font-mono text-green-300/90 overflow-x-auto leading-relaxed shadow-inner">
                <code>{fixCode}</code>
              </pre>
            </div>

            {/* DEVELOPER RECOMMENDATION */}
            {fixRecommendation && (
              <div className="p-4 rounded-xl bg-green-500/5 border border-green-400/15">
                <div className="text-[10px] font-mono text-green-300/60 mb-1">
                  DEVSECOPS RECOMMENDATION
                </div>
                <p className="text-xs text-white/70 font-sans leading-relaxed">
                  {fixRecommendation}
                </p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
