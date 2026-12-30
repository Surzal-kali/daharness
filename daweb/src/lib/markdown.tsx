import type { ComponentChildren } from 'preact'
import { useState } from 'preact/hooks'

// Zero-dependency, XSS-safe Markdown renderer returning Preact JSX directly.
// Raw HTML is never parsed or injected (no dangerouslySetInnerHTML), so target
// output quoted inside model replies or thinking traces stays strictly text.

function isSafeHref(raw: string): boolean {
  const trimmed = raw.trim().toLowerCase()
  return trimmed.startsWith('https://') || trimmed.startsWith('http://')
}

function CopyCodeButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      class="md-copy-btn"
      onClick={() => {
        void navigator.clipboard
          ?.writeText(text)
          .then(() => {
            setCopied(true)
            window.setTimeout(() => setCopied(false), 1200)
          })
          .catch(() => {
            // Clipboard unavailable (e.g. non-HTTPS origin or denied permission).
          })
      }}
    >
      {copied ? 'COPIED' : 'COPY'}
    </button>
  )
}

function renderInline(text: string, keyPrefix: string): ComponentChildren[] {
  const nodes: ComponentChildren[] = []
  // Tokenize inline code, links, bold, italic, and strikethrough.
  const pattern =
    /(`[^`]+`)|(\[[^\]]+\]\([^)\s]+\))|(\*\*[^*\n]+\*\*)|(\*[^*\n]+\*)|(~~[^~\n]+~~)/g
  let last = 0
  let match: RegExpExecArray | null
  let idx = 0

  while ((match = pattern.exec(text)) !== null) {
    if (match.index > last) {
      nodes.push(text.slice(last, match.index))
    }
    const token = match[0]
    const key = `${keyPrefix}-${idx++}`
    if (match[1]) {
      nodes.push(
        <code class="md-inline-code" key={key}>
          {token.slice(1, -1)}
        </code>,
      )
    } else if (match[2]) {
      const splitIdx = token.indexOf('](')
      const label = token.slice(1, splitIdx)
      const href = token.slice(splitIdx + 2, -1)
      if (isSafeHref(href)) {
        nodes.push(
          <a class="md-link" key={key} href={href} target="_blank" rel="noreferrer noopener">
            {label}
          </a>,
        )
      } else {
        nodes.push(token)
      }
    } else if (match[3]) {
      nodes.push(<strong key={key}>{renderInline(token.slice(2, -2), key)}</strong>)
    } else if (match[4]) {
      nodes.push(<em key={key}>{renderInline(token.slice(1, -1), key)}</em>)
    } else if (match[5]) {
      nodes.push(<del key={key}>{renderInline(token.slice(2, -2), key)}</del>)
    }
    last = match.index + token.length
  }

  if (last < text.length) {
    nodes.push(text.slice(last))
  }
  return nodes
}

export function Markdown({ content, className = '' }: { content: string; className?: string }) {
  const lines = (content || '').replace(/\r\n/g, '\n').split('\n')
  const blocks: ComponentChildren[] = []
  let i = 0
  let bIdx = 0

  while (i < lines.length) {
    const line = lines[i]

    // Fenced code block
    const fence = line.match(/^```([A-Za-z0-9_+-]*)\s*$/)
    if (fence) {
      const lang = fence[1] || 'text'
      const codeLines: string[] = []
      i += 1
      while (i < lines.length && !lines[i].startsWith('```')) {
        codeLines.push(lines[i])
        i += 1
      }
      if (i < lines.length) i += 1
      const codeText = codeLines.join('\n')
      blocks.push(
        <div class="md-code-block" key={`b-${bIdx++}`}>
          <div class="md-code-head">
            <span>{lang}</span>
            <CopyCodeButton text={codeText} />
          </div>
          <pre>
            <code>{codeText}</code>
          </pre>
        </div>,
      )
      continue
    }

    // Blank line
    if (!line.trim()) {
      i += 1
      continue
    }

    // Horizontal rule
    if (/^(\s*[-*_]\s*){3,}$/.test(line)) {
      blocks.push(<hr class="md-hr" key={`b-${bIdx++}`} />)
      i += 1
      continue
    }

    // Heading
    const heading = line.match(/^(#{1,4})\s+(.+)$/)
    if (heading) {
      const level = heading[1].length
      const inner = renderInline(heading[2], `h-${bIdx}`)
      const key = `b-${bIdx++}`
      if (level === 1) blocks.push(<h1 class="md-h" key={key}>{inner}</h1>)
      else if (level === 2) blocks.push(<h2 class="md-h" key={key}>{inner}</h2>)
      else if (level === 3) blocks.push(<h3 class="md-h" key={key}>{inner}</h3>)
      else blocks.push(<h4 class="md-h" key={key}>{inner}</h4>)
      i += 1
      continue
    }

    // Pipe table (header + separator)
    if (
      line.includes('|') &&
      i + 1 < lines.length &&
      /^\s*\|?[\s:-]+\|[\s|:-]+\|?\s*$/.test(lines[i + 1])
    ) {
      const splitRow = (r: string) =>
        r
          .trim()
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((c) => c.trim())
      const header = splitRow(line)
      i += 2
      const rows: string[][] = []
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
        rows.push(splitRow(lines[i]))
        i += 1
      }
      const key = `b-${bIdx++}`
      blocks.push(
        <div class="md-table-wrap" key={key}>
          <table class="md-table">
            <thead>
              <tr>
                {header.map((cell, ci) => (
                  <th key={`${key}-th-${ci}`}>{renderInline(cell, `${key}-th-${ci}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, ri) => (
                <tr key={`${key}-tr-${ri}`}>
                  {header.map((_, ci) => (
                    <td key={`${key}-td-${ri}-${ci}`}>
                      {renderInline(row[ci] || '', `${key}-td-${ri}-${ci}`)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      )
      continue
    }

    // Blockquote
    if (line.trimStart().startsWith('>')) {
      const qLines: string[] = []
      while (i < lines.length && lines[i].trimStart().startsWith('>')) {
        qLines.push(lines[i].replace(/^\s*>\s?/, ''))
        i += 1
      }
      const key = `b-${bIdx++}`
      blocks.push(
        <blockquote class="md-quote" key={key}>
          {renderInline(qLines.join('\n'), key)}
        </blockquote>,
      )
      continue
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const items: string[] = []
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*+]\s+/, ''))
        i += 1
      }
      const key = `b-${bIdx++}`
      blocks.push(
        <ul class="md-list" key={key}>
          {items.map((item, li) => (
            <li key={`${key}-li-${li}`}>{renderInline(item, `${key}-li-${li}`)}</li>
          ))}
        </ul>,
      )
      continue
    }

    // Ordered list
    if (/^\s*\d+[.)]\s+/.test(line)) {
      const items: string[] = []
      while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+[.)]\s+/, ''))
        i += 1
      }
      const key = `b-${bIdx++}`
      blocks.push(
        <ol class="md-list" key={key}>
          {items.map((item, li) => (
            <li key={`${key}-li-${li}`}>{renderInline(item, `${key}-li-${li}`)}</li>
          ))}
        </ol>,
      )
      continue
    }

    // Paragraph (stop before special block starters)
    const pLines: string[] = [line]
    i += 1
    while (
      i < lines.length &&
      lines[i].trim() &&
      !lines[i].startsWith('```') &&
      !lines[i].match(/^(#{1,4})\s+/) &&
      !lines[i].trimStart().startsWith('>') &&
      !/^\s*[-*+]\s+/.test(lines[i]) &&
      !/^\s*\d+[.)]\s+/.test(lines[i])
    ) {
      pLines.push(lines[i])
      i += 1
    }
    const key = `b-${bIdx++}`
    blocks.push(
      <p class="md-p" key={key}>
        {renderInline(pLines.join('\n'), key)}
      </p>,
    )
  }

  return <div class={`md-root ${className}`}>{blocks}</div>
}
