/**
 * Rendering of untrusted text (CLAUDE.md security rule 6, PRD 5.5).
 *
 *  - Raw logs, URIs, headers and IoCs are only ever rendered as React text children inside an
 *    escaped <pre><code>: React escapes them, nothing is parsed as HTML.
 *  - Markdown (LLM summaries) is converted to HTML by `marked`, sanitized by DOMPurify with
 *    FORBID_TAGS script/iframe/object/embed and a tag/attribute allow-list, and then rebuilt as React
 *    elements from the sanitized DOM. The HTML string is never injected into the page, so there is no
 *    dangerouslySetInnerHTML anywhere in this app (ESLint forbids it).
 */
import DOMPurify from "dompurify";
import { marked } from "marked";
import { createElement, type ReactNode } from "react";

const ALLOWED_TAGS = [
  "p", "br", "strong", "em", "b", "i", "del", "code", "pre", "ul", "ol", "li", "blockquote",
  "h1", "h2", "h3", "h4", "h5", "h6", "a", "hr", "table", "thead", "tbody", "tr", "th", "td",
];
const ALLOWED_SET = new Set(ALLOWED_TAGS);
const VOID_TAGS = new Set(["br", "hr"]);
const SAFE_HREF = /^(https?:|mailto:)/i;

export function sanitizeMarkdown(markdown: string): DocumentFragment {
  const html = marked.parse(markdown, { async: false, gfm: true, breaks: true });
  return DOMPurify.sanitize(html, {
    FORBID_TAGS: ["script", "iframe", "object", "embed"],
    FORBID_ATTR: ["style"],
    ALLOWED_TAGS,
    ALLOWED_ATTR: ["href", "title"],
    RETURN_DOM_FRAGMENT: true,
  });
}

function toReact(node: Node, key: string): ReactNode {
  if (node.nodeType === Node.TEXT_NODE) return node.textContent;
  if (node.nodeType !== Node.ELEMENT_NODE) return null;
  const el = node as Element;
  const tag = el.tagName.toLowerCase();
  const children = Array.from(el.childNodes).map((c, i) => toReact(c, `${key}.${i}`));
  if (!ALLOWED_SET.has(tag)) return children; // unwrap anything unexpected, keep its text
  if (VOID_TAGS.has(tag)) return createElement(tag, { key });
  if (tag === "a") {
    const href = el.getAttribute("href") ?? "";
    return createElement(
      "a",
      SAFE_HREF.test(href)
        ? { key, href, target: "_blank", rel: "noopener noreferrer nofollow", className: "text-accent-400 underline underline-offset-2 hover:text-accent-300" }
        : { key },
      ...children,
    );
  }
  return createElement(tag, { key }, ...children);
}

export function SafeMarkdown({ text, className }: { text: string; className?: string }) {
  const fragment = sanitizeMarkdown(text);
  return (
    <div className={`md ${className ?? ""}`}>
      {Array.from(fragment.childNodes).map((n, i) => toReact(n, String(i)))}
    </div>
  );
}

/** Raw attacker-controlled text in an escaped <pre><code>. Never HTML. */
export function CodeBlock({ text, className }: { text: string; className?: string }) {
  return (
    <pre
      className={`overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-ink-950 p-3 font-mono text-xs text-slate-300 ${className ?? ""}`}
    >
      <code>{text}</code>
    </pre>
  );
}

/** Inline attacker-controlled value (IP, URI fragment, username...). React escapes the child. */
export function Mono({ children, className }: { children: string; className?: string }) {
  // Wraps between words when it can, and inside a long hostile string only when it must.
  return <code className={`font-mono text-xs [overflow-wrap:anywhere] ${className ?? ""}`}>{children}</code>;
}
