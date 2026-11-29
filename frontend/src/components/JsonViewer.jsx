import { useMemo, useState } from 'react';

// Renders JSON with light syntax colouring. Text is escaped by React; no HTML injection.
function tokenize(json) {
  const pattern = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  const parts = [];
  let last = 0;
  let match;
  while ((match = pattern.exec(json)) !== null) {
    if (match.index > last) parts.push({ text: json.slice(last, match.index), cls: '' });
    if (match[1]) {
      parts.push({ text: match[1], cls: match[2] ? 'json-key' : 'json-string' });
      if (match[2]) parts.push({ text: match[2], cls: '' });
    } else if (match[3]) {
      parts.push({ text: match[3], cls: 'json-literal' });
    } else {
      parts.push({ text: match[4], cls: 'json-number' });
    }
    last = pattern.lastIndex;
  }
  if (last < json.length) parts.push({ text: json.slice(last), cls: '' });
  return parts;
}

export default function JsonViewer({ data, title, defaultOpen = true, maxHeight = 420 }) {
  const [copied, setCopied] = useState(false);
  const text = useMemo(() => (data === undefined ? 'undefined' : JSON.stringify(data, null, 2)), [data]);
  const tokens = useMemo(() => tokenize(text), [text]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  return (
    <details className="json-viewer" open={defaultOpen}>
      <summary>
        <span>{title || 'JSON'}</span>
        <button type="button" className="btn btn-ghost btn-xs" onClick={(e) => { e.preventDefault(); copy(); }}>
          {copied ? 'Copied' : 'Copy'}
        </button>
      </summary>
      <pre className="json-body" style={{ maxHeight }}>
        <code>
          {tokens.map((t, i) => (t.cls ? <span key={i} className={t.cls}>{t.text}</span> : t.text))}
        </code>
      </pre>
    </details>
  );
}
