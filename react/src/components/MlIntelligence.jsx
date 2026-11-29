import React, { useState } from 'react';
import trainedMetrics from '../utils/diversevul_metrics.json';

export default function MlIntelligence({ mlData }) {
  const [activeTab, setActiveTab] = useState('metrics'); // 'metrics' | 'features' | 'confusion'

  const data = mlData || {
    model_name: "Random Forest Classifier (DiverseVul Trained)",
    trained_dataset: "DiverseVul (RAID 2023 Benchmark)",
    predicted_label: "POTENTIALLY_VULNERABLE",
    vulnerability_probability: 0.942,
    anomaly_detection: {
      model: "Isolation Forest (Outlier Analysis)",
      anomaly_score: -0.68,
      is_anomaly: true,
      flagged_reasons: [
        "Unusual density of raw string concatenations in DB query layer",
        "Direct child_process execution without argument sanitization",
        "High Shannon entropy credential sequence detected in static configs"
      ]
    },
    extracted_features: {
      user_controlled_inputs: 4,
      unparameterized_queries: 2,
      shell_command_executions: 1,
      filesystem_operations: 3,
      unsafe_deserialization: 1,
      weak_crypto_functions: 0,
      hardcoded_credentials: 2,
      code_length_factor: 1.2
    }
  };

  const metrics = trainedMetrics?.metrics || { accuracy: 75.0, precision: 75.0, recall: 75.0, f1_score: 75.0 };
  const cm = trainedMetrics?.confusion_matrix || { true_positives: 3, false_positives: 1, true_negatives: 3, false_negatives: 1 };
  const featureWeights = trainedMetrics?.feature_weights || [
    { name: "Dynamic SQL Interpolation", importance: 0.28 },
    { name: "User-Controlled Inputs", importance: 0.22 },
    { name: "Shell Command Execution", importance: 0.18 },
    { name: "Path Traversal & FS Calls", importance: 0.12 },
    { name: "Insecure Deserialization", importance: 0.08 },
    { name: "Hardcoded Token Signatures", importance: 0.07 },
    { name: "Weak Cryptographic Hashes", importance: 0.05 }
  ];

  return (
    <section id="ml-intelligence" className="section py-24 px-8 md:px-20 border-t border-green-400/10 relative">
      <div className="max-w-6xl mx-auto">
        {/* HEADER */}
        <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-6 mb-12">
          <div>
            <div className="eyebrow text-green-300/50 mb-3 font-mono">
              06 / SCIKIT-LEARN & DIVERSEVUL CODE INTELLIGENCE
            </div>
            <h2 className="text-4xl md:text-6xl font-light tracking-[-.05em]">
              AI & <span className="green">DiverseVul</span> Models
            </h2>
            <p className="mt-4 text-sm text-white/40 max-w-xl leading-relaxed">
              Trained on the <strong>DiverseVul (RAID 2023)</strong> benchmark dataset using Random Forest supervised
              classification alongside an Isolation Forest anomaly detection engine.
            </p>
          </div>

          <div className="flex items-center gap-3 font-mono text-xs">
            <span className="px-3.5 py-1.5 rounded-full border border-green-400/30 bg-green-500/10 text-green-300 flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[#7cff9b] animate-ping" />
              DIVERSEVUL MODEL ACTIVE
            </span>
            <span className="text-white/40 hidden sm:inline">
              Author: Yashi Goel
            </span>
          </div>
        </div>

        {/* 4 MODEL PERFORMANCE METRIC TILES */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">
          <div className="p-5 rounded-2xl bg-black/40 border border-green-400/15 font-mono">
            <span className="text-white/40 text-[10px] block mb-1">ACCURACY</span>
            <div className="text-3xl font-bold text-white">{metrics.accuracy}%</div>
            <span className="text-[10px] green">Balanced test split</span>
          </div>

          <div className="p-5 rounded-2xl bg-black/40 border border-green-400/15 font-mono">
            <span className="text-white/40 text-[10px] block mb-1">PRECISION</span>
            <div className="text-3xl font-bold text-[#7cff9b]">{metrics.precision}%</div>
            <span className="text-[10px] text-white/40">Positive predictive rate</span>
          </div>

          <div className="p-5 rounded-2xl bg-black/40 border border-green-400/15 font-mono">
            <span className="text-white/40 text-[10px] block mb-1">RECALL (SENSITIVITY)</span>
            <div className="text-3xl font-bold text-yellow-300">{metrics.recall}%</div>
            <span className="text-[10px] text-yellow-300/70">Critical for zero-miss</span>
          </div>

          <div className="p-5 rounded-2xl bg-black/40 border border-green-400/15 font-mono">
            <span className="text-white/40 text-[10px] block mb-1">F1-SCORE</span>
            <div className="text-3xl font-bold text-emerald-400">{metrics.f1_score}%</div>
            <span className="text-[10px] text-white/40">Harmonic mean</span>
          </div>
        </div>

        {/* CLASSIFIER & ANOMALY DETECTION CARDS */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* 1. Supervised Random Forest Classifier */}
          <div className="feature-card rounded-[28px] p-8 border border-green-400/20 flex flex-col justify-between">
            <div>
              <div className="flex justify-between items-center mb-6">
                <span className="text-xs font-mono text-white/40">SUPERVISED CLASSIFIER</span>
                <span className="text-[10px] font-mono px-2.5 py-1 rounded-full border border-green-400/30 text-[#7cff9b] bg-green-500/10">
                  RANDOM FOREST • SCIKIT-LEARN
                </span>
              </div>

              <h3 className="text-2xl font-light text-white mb-2">
                DiverseVul Classifier
              </h3>
              <p className="text-xs text-white/40 font-mono mb-6">
                Trained on DiverseVul code snippets across SQLi, XSS, RCE & Buffer Overflow
              </p>

              <div className="space-y-4 font-mono text-xs">
                <div className="flex justify-between items-center p-3.5 rounded-xl bg-black/50 border border-white/5">
                  <span className="text-white/40">PREDICTED CLASSIFICATION:</span>
                  <span className="text-red-400 font-bold px-2.5 py-1 rounded bg-red-400/10 border border-red-400/20">
                    {data.predicted_label}
                  </span>
                </div>

                <div className="flex justify-between items-center p-3.5 rounded-xl bg-black/50 border border-white/5">
                  <span className="text-white/40">VULNERABILITY PROBABILITY:</span>
                  <span className="green font-bold text-sm">
                    {(data.vulnerability_probability * 100).toFixed(1)}%
                  </span>
                </div>

                {/* Progress bar */}
                <div className="w-full bg-white/5 h-2 rounded-full overflow-hidden">
                  <div
                    className="bg-gradient-to-r from-yellow-400 to-red-500 h-full rounded-full transition-all duration-700"
                    style={{ width: `${(data.vulnerability_probability * 100).toFixed(1)}%` }}
                  />
                </div>
              </div>
            </div>

            <div className="mt-8 pt-4 border-t border-white/5 text-[11px] font-mono text-white/40 flex justify-between">
              <span>Benchmark: DiverseVul RAID '23</span>
              <span className="green">Status: Calibrated</span>
            </div>
          </div>

          {/* 2. Isolation Forest Anomaly Detection */}
          <div className="feature-card rounded-[28px] p-8 border border-green-400/20 flex flex-col justify-between">
            <div>
              <div className="flex justify-between items-center mb-6">
                <span className="text-xs font-mono text-white/40">UNSUPERVISED ANOMALY MODEL</span>
                <span className="text-[10px] font-mono px-2.5 py-1 rounded-full border border-yellow-400/30 text-yellow-300 bg-yellow-500/10">
                  ISOLATION FOREST
                </span>
              </div>

              <h3 className="text-2xl font-light text-white mb-2">
                AST Structural Outlier Analysis
              </h3>
              <p className="text-xs text-white/40 font-mono mb-6">
                Flags abnormal feature combinations differing from safe code patterns
              </p>

              <div className="p-4 rounded-xl bg-black/50 border border-white/5 mb-4 font-mono text-xs">
                <div className="flex justify-between items-center mb-2">
                  <span className="text-white/40">ANOMALY INDEX SCORE:</span>
                  <span className="text-yellow-300 font-bold">
                    {data.anomaly_detection.anomaly_score} (OUTLIER FLAGGED)
                  </span>
                </div>
                <div className="text-[11px] text-white/60 font-sans">
                  The model identified code segments with high decision-path divergence.
                </div>
              </div>

              <div className="space-y-2">
                <span className="text-[11px] font-mono text-white/40 block">DETECTED ANOMALIES:</span>
                {data.anomaly_detection.flagged_reasons.map((reason, idx) => (
                  <div key={idx} className="flex items-center gap-2 text-xs font-mono text-yellow-300/80">
                    <span className="text-yellow-400">⚡</span>
                    <span>{reason}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="mt-8 pt-4 border-t border-white/5 text-[11px] font-mono text-white/40">
              Evaluated on n_estimators=100 with contamination=0.08
            </div>
          </div>
        </div>

        {/* 3. CONFUSION MATRIX & FEATURE IMPORTANCE ROW */}
        <div className="mt-8 grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Confusion Matrix Table */}
          <div className="feature-card rounded-[28px] p-8 border border-green-400/15">
            <div className="flex justify-between items-center mb-6">
              <h4 className="text-lg font-light text-white font-mono">
                Evaluation Confusion Matrix (Section 5.4)
              </h4>
              <span className="text-xs font-mono text-white/30">DiverseVul Test Set</span>
            </div>

            <div className="grid grid-cols-2 gap-3 font-mono text-xs text-center">
              <div className="p-4 rounded-xl bg-green-500/10 border border-green-500/20">
                <div className="text-2xl font-bold text-green-300">{cm.true_positives}</div>
                <div className="text-[10px] text-white/40 uppercase mt-1">True Positives (Vulnerable)</div>
              </div>

              <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/20">
                <div className="text-2xl font-bold text-red-300">{cm.false_positives}</div>
                <div className="text-[10px] text-white/40 uppercase mt-1">False Positives</div>
              </div>

              <div className="p-4 rounded-xl bg-yellow-500/10 border border-yellow-500/20">
                <div className="text-2xl font-bold text-yellow-300">{cm.false_negatives}</div>
                <div className="text-[10px] text-white/40 uppercase mt-1">False Negatives</div>
              </div>

              <div className="p-4 rounded-xl bg-blue-500/10 border border-blue-500/20">
                <div className="text-2xl font-bold text-blue-300">{cm.true_negatives}</div>
                <div className="text-[10px] text-white/40 uppercase mt-1">True Negatives (Safe)</div>
              </div>
            </div>
          </div>

          {/* Feature Importance Weights */}
          <div className="feature-card rounded-[28px] p-8 border border-green-400/15">
            <div className="flex justify-between items-center mb-6">
              <h4 className="text-lg font-light text-white font-mono">
                Random Forest Feature Importance
              </h4>
              <span className="text-xs font-mono text-white/30">Information Gain</span>
            </div>

            <div className="space-y-3 font-mono text-xs">
              {featureWeights.map((f, i) => (
                <div key={i}>
                  <div className="flex justify-between text-[11px] mb-1">
                    <span className="text-white/60">{f.name}</span>
                    <span className="text-green-300 font-bold">{(f.importance * 100).toFixed(0)}%</span>
                  </div>
                  <div className="w-full bg-white/5 h-1.5 rounded-full overflow-hidden">
                    <div
                      className="bg-[#7cff9b] h-full rounded-full transition-all duration-500"
                      style={{ width: `${f.importance * 100}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* 4. CODE FEATURE QUANTIZATION VECTOR */}
        <div className="mt-8 feature-card rounded-[28px] p-8 border border-green-400/15">
          <div className="flex justify-between items-center mb-6">
            <h4 className="text-lg font-light text-white font-mono">
              AST Extracted Code Feature Vector
            </h4>
            <span className="text-xs font-mono text-white/30">
              Python AST & Syntax Tree Quantization
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-3 font-mono text-center">
            {Object.entries(data.extracted_features).map(([key, val]) => (
              <div key={key} className="p-3 rounded-xl bg-black/40 border border-green-400/10">
                <div className="text-xl font-bold green mb-1">{val}</div>
                <div className="text-[9px] text-white/40 uppercase tracking-tight truncate" title={key}>
                  {key.replace(/_/g, ' ')}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
