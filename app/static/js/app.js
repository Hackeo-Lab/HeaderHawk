const scanForm = document.getElementById('scanForm');
const targetUrlInput = document.getElementById('targetUrl');
const followRedirectsInput = document.getElementById('followRedirects');
const scanButton = document.getElementById('scanButton');
const errorBox = document.getElementById('scanError');
const resultsPanel = document.getElementById('resultsPanel');
const gradeNode = document.getElementById('grade');
const scoreNode = document.getElementById('score');
const statusCodeNode = document.getElementById('statusCode');
const responseTimeNode = document.getElementById('responseTime');
const requestedUrlNode = document.getElementById('requestedUrl');
const finalUrlNode = document.getElementById('finalUrl');
const scannedAtNode = document.getElementById('scannedAt');
const headerBadgesNode = document.getElementById('headerBadges');
const findingsListNode = document.getElementById('findingsList');
const rawHeadersNode = document.getElementById('rawHeaders');
const copyHeadersButton = document.getElementById('copyHeadersButton');

function setError(message) {
  errorBox.textContent = message;
  errorBox.classList.remove('d-none');
}

function clearError() {
  errorBox.textContent = '';
  errorBox.classList.add('d-none');
}

function setLoading(isLoading) {
  scanButton.disabled = isLoading;
  scanButton.textContent = isLoading ? 'Scanning…' : 'Scan';
}

function renderBadges(findings) {
  headerBadgesNode.innerHTML = '';
  findings.forEach((finding) => {
    const badge = document.createElement('span');
    badge.className = `header-badge ${finding.status}`;
    badge.textContent = finding.header;
    headerBadgesNode.appendChild(badge);
  });
}

function renderFindings(findings) {
  findingsListNode.innerHTML = '';
  findings.forEach((finding) => {
    const card = document.createElement('article');
    card.className = 'finding-card';

    const header = document.createElement('div');
    header.className = 'finding-header';

    const title = document.createElement('h3');
    title.className = 'finding-title';
    title.textContent = finding.header;

    const status = document.createElement('span');
    status.className = `finding-status ${finding.status}`;
    status.textContent = finding.status;

    header.appendChild(title);
    header.appendChild(status);

    const body = document.createElement('div');
    body.className = 'finding-body';
    body.innerHTML = `
      <p><strong>Risk:</strong> ${finding.severity}</p>
      <p><strong>Message:</strong> ${escapeHtml(finding.message)}</p>
      <p><strong>Recommendation:</strong> ${escapeHtml(finding.recommendation)}</p>
      ${finding.example ? `<p><strong>Example:</strong> ${escapeHtml(finding.example)}</p>` : ''}
    `;

    card.appendChild(header);
    card.appendChild(body);
    findingsListNode.appendChild(card);
  });
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function renderRawHeaders(rawHeaders) {
  const text = Object.entries(rawHeaders)
    .map(([key, value]) => `${key}: ${value}`)
    .join('\n');
  rawHeadersNode.textContent = text || 'No response headers were returned.';
}

async function performScan(event) {
  event.preventDefault();
  clearError();

  const url = targetUrlInput.value.trim();
  if (!url) {
    setError('Please enter a valid URL to scan.');
    return;
  }

  setLoading(true);

  try {
    const response = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, follow_redirects: followRedirectsInput.checked }),
    });

    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.detail || 'The scan could not be completed.');
    }

    gradeNode.textContent = payload.grade;
    scoreNode.textContent = `${payload.score}`;
    statusCodeNode.textContent = payload.status_code;
    responseTimeNode.textContent = `${payload.response_time_ms} ms`;
    requestedUrlNode.textContent = payload.requested_url;
    finalUrlNode.textContent = payload.final_url;
    scannedAtNode.textContent = payload.scanned_at;

    renderBadges(payload.findings);
    renderFindings(payload.findings);
    renderRawHeaders(payload.raw_headers);
    resultsPanel.classList.remove('d-none');
    window.scrollTo({ top: resultsPanel.offsetTop - 20, behavior: 'smooth' });
  } catch (error) {
    setError(error.message || 'Unable to scan the target URL.');
  } finally {
    setLoading(false);
  }
}

copyHeadersButton.addEventListener('click', async () => {
  const text = rawHeadersNode.textContent;
  try {
    await navigator.clipboard.writeText(text);
    copyHeadersButton.textContent = 'Copied';
    setTimeout(() => {
      copyHeadersButton.textContent = 'Copy';
    }, 1500);
  } catch (error) {
    const fallback = document.createElement('textarea');
    fallback.value = text;
    document.body.appendChild(fallback);
    fallback.select();
    document.execCommand('copy');
    document.body.removeChild(fallback);
    copyHeadersButton.textContent = 'Copied';
    setTimeout(() => {
      copyHeadersButton.textContent = 'Copy';
    }, 1500);
  }
});

scanForm.addEventListener('submit', performScan);
