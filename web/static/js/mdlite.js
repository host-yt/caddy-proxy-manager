// mdlite.js - XSS-safe markdown->HTML renderer (self-hosted, no dependencies)
// Security: HTML entities are escaped FIRST, then only a whitelist of transforms applied.
// No raw HTML passthrough.
(function (root) {
  'use strict';

  function escHtml(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // Only root-relative panel paths. Browsers strip tabs and newlines from URLs.
  function safeHref(href) {
    var h = (href || '').trim();
    if (h.charAt(0) === '/' && h.charAt(1) !== '/' && !/[\\\x00-\x1f]/.test(h)) return h;
    return null; // drop unsafe href, keep link text
  }

  // Same result as line.match(/^(#{1,3})\s+(.+)$/) without that pattern's
  // quadratic backtracking, where \s+ and .+ compete for a whitespace run.
  function headingMatch(line) {
    var m = /^(#{1,3})(\s+)/.exec(line);
    if (!m) return null;
    var text = line.slice(m[0].length);
    if (text === '' && m[2].length > 1) text = m[2].slice(-1);
    return text !== '' && !/[\r\u2028\u2029]/.test(text) ? [line, m[1], text] : null;
  }

  function mdlite(text) {
    if (typeof text !== 'string') return '';

    // Split into blocks (double newlines = paragraph breaks)
    // Process fenced code blocks first (before escaping inline)
    var blocks = [];
    var remaining = text;

    // Extract fenced code blocks before any other processing
    // We'll use placeholders to protect them from inline transforms
    var codeBlocks = [];
    remaining = remaining.replace(/```([^\n]*)\n([\s\S]*?)```/g, function (_, lang, code) {
      var idx = codeBlocks.length;
      // Escape HTML in the raw code content
      codeBlocks.push('<pre><code>' + escHtml(code.replace(/\n$/, '')) + '</code></pre>');
      return '\x00CODE' + idx + '\x00';
    });

    // Now split into lines for block-level processing
    var lines = remaining.split('\n');
    var output = [];
    var i = 0;

    while (i < lines.length) {
      var line = lines[i];

      // Code block placeholder
      if (/^\x00CODE\d+\x00$/.test(line.trim())) {
        var cidx = parseInt(line.trim().replace(/\x00CODE(\d+)\x00/, '$1'), 10);
        output.push(codeBlocks[cidx]);
        i++;
        continue;
      }

      // Headings (h1-h3 only)
      var hm = headingMatch(line);
      if (hm) {
        var hlevel = hm[1].length;
        output.push('<h' + hlevel + '>' + inlineTransform(hm[2]) + '</h' + hlevel + '>');
        i++;
        continue;
      }

      // Table: pipe-delimited with separator row
      if (/\|/.test(line) && i + 1 < lines.length && /^\|?[\s|:-]+\|?$/.test(lines[i + 1])) {
        var parseRow = function (r) {
          return r.replace(/^\||\|$/g, '').split('|').map(function (c) { return inlineTransform(c.trim()); });
        };
        var headers = parseRow(line);
        i += 2; // skip header + separator
        var tableHtml = '<thead><tr>' + headers.map(function (h) { return '<th>' + h + '</th>'; }).join('') + '</tr></thead><tbody>';
        while (i < lines.length && /\|/.test(lines[i]) && lines[i].trim() !== '') {
          var cells = parseRow(lines[i]);
          tableHtml += '<tr>' + cells.map(function (c) { return '<td>' + c + '</td>'; }).join('') + '</tr>';
          i++;
        }
        tableHtml += '</tbody>';
        output.push('<table>' + tableHtml + '</table>');
        continue;
      }

      // Unordered list
      if (/^[-*+]\s+/.test(line)) {
        var ulItems = [];
        while (i < lines.length && /^[-*+]\s+/.test(lines[i])) {
          ulItems.push('<li>' + inlineTransform(lines[i].replace(/^[-*+]\s+/, '')) + '</li>');
          i++;
        }
        output.push('<ul>' + ulItems.join('') + '</ul>');
        continue;
      }

      // Ordered list
      if (/^\d+\.\s+/.test(line)) {
        var olItems = [];
        while (i < lines.length && /^\d+\.\s+/.test(lines[i])) {
          olItems.push('<li>' + inlineTransform(lines[i].replace(/^\d+\.\s+/, '')) + '</li>');
          i++;
        }
        output.push('<ol>' + olItems.join('') + '</ol>');
        continue;
      }

      // Blank line - skip (paragraph separation)
      if (line.trim() === '') {
        i++;
        continue;
      }

      // Paragraph: accumulate consecutive non-special lines. The current line
      // is always consumed (an empty "# " heading matches no branch above), so
      // every outer iteration advances i.
      var paraLines = [];
      do {
        paraLines.push(inlineTransform(lines[i]));
        i++;
      } while (
        i < lines.length &&
        lines[i].trim() !== '' &&
        !headingMatch(lines[i]) &&
        !/^[-*+]\s+/.test(lines[i]) &&
        !/^\d+\.\s+/.test(lines[i]) &&
        !/^\x00CODE\d+\x00$/.test(lines[i].trim())
      );
      output.push('<p>' + paraLines.join('<br>') + '</p>');
    }

    return output.join('\n');
  }

  function inlineTransform(s) {
    // s is raw text (not yet escaped); escape first, then apply inline transforms
    var t = escHtml(s);

    // Inline code (backtick) - protect from further transforms
    var inlineCodes = [];
    t = t.replace(/`([^`]+)`/g, function (_, code) {
      var idx = inlineCodes.length;
      // code is already HTML-escaped from escHtml above
      inlineCodes.push('<code>' + code + '</code>');
      return '\x01IC' + idx + '\x01';
    });

    // Bold (**text** or __text__)
    t = t.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    t = t.replace(/__([^_]+)__/g, '<strong>$1</strong>');

    // Italic (*text* or _text_) - single markers, not preceded/followed by same
    t = t.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    t = t.replace(/_([^_]+)_/g, '<em>$1</em>');

    // Links [text](url) - href already HTML-escaped by escHtml, need to decode for check
    t = t.replace(/\[([^\]]*)\]\(([^)]*)\)/g, function (_, linkText, href) {
      // href was escaped by escHtml; decode for the check then re-escape. &amp; goes last so "&amp;lt;" is not decoded twice.
      var rawHref = href.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
      var safe = safeHref(rawHref);
      if (!safe) return linkText; // drop link, keep text
      return '<a href="' + escHtml(safe) + '" target="_blank" rel="noopener noreferrer">' + linkText + '</a>';
    });

    // Restore inline codes
    inlineCodes.forEach(function (html, idx) {
      t = t.replace('\x01IC' + idx + '\x01', html);
    });

    return t;
  }

  root.mdlite = mdlite;
}(window));
