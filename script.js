// Fake Wi-Fi Detector: rule-based risk scoring

const KNOWN_BRANDS = [
  "starbucks","mcdonalds","airport","railway","irctc","jiofi","airtel","bsnl",
  "free wifi","public wifi","hotel","guest","cafe","mall","marwadi"
];

// Weight of each user-reported sign (points added to risk)
const FLAGS = {
  duplicate:   { pts: 25, msg: "Several networks share one name. Attackers clone real names to make an “evil twin”." },
  portal:      { pts: 35, msg: "A free Wi-Fi login page should never ask for card, bank or OTP details." },
  cert:        { pts: 30, msg: "Certificate warnings suggest someone may be intercepting your traffic." },
  autoconnect: { pts: 15, msg: "Auto-joining happens when a fake network copies a name your device already knows." },
  redirect:    { pts: 30, msg: "Known websites redirecting to odd pages is a classic spoofing sign." },
  noowner:     { pts: 20, msg: "No one can confirm the network is theirs, so its owner is unverified." }
};

const $ = id => document.getElementById(id);

// Levenshtein distance for look-alike name detection
function lev(a, b) {
  const m = a.length, n = b.length;
  const d = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      d[i][j] = Math.min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + (a[i-1] === b[j-1] ? 0 : 1));
  return d[m][n];
}

const norm = s => s.toLowerCase().replace(/[^a-z0-9]/g, "");

function analyze() {
  const ssid = $("ssid").value.trim();
  if (!ssid) { alert("Enter the network name first."); $("ssid").focus(); return; }

  const trusted = $("trusted").value.trim();
  const security = $("security").value;
  const signal = +$("signal").value;
  let score = 0;
  const reasons = [];

  // 1. Security type
  if (security === "open") { score += 25; reasons.push({ t: "No encryption. Anyone nearby can read what you send.", lvl: "bad" }); }
  else if (security === "wep") { score += 20; reasons.push({ t: "WEP is outdated and can be cracked in minutes.", lvl: "warn" }); }
  else if (security === "wpa3") { score -= 5; reasons.push({ t: "WPA3 is the strongest standard, a good sign.", lvl: "safe" }); }

  // 2. Name checks
  const n = norm(ssid);
  if (trusted) {
    const t = norm(trusted);
    const dist = lev(n, t);
    if (n !== t && dist <= 3) {
      score += 35;
      reasons.push({ t: `“${ssid}” is very close to “${trusted}” but not identical. Look-alike names are a common trick.`, lvl: "bad" });
    } else if (n === t) {
      reasons.push({ t: "Name matches the official name. Confirm the password with staff.", lvl: "safe" });
    }
  }
  if (/free|open|public|guest|login|hotspot/i.test(ssid) && security === "open") {
    score += 10; reasons.push({ t: "Generic “free/public” names on open networks are favourite bait.", lvl: "warn" });
  }
  if (/[01]{1}/.test(ssid) && /(?:[a-z]0[a-z]|[a-z]1[a-z]|l1|0o)/i.test(ssid)) {
    score += 10; reasons.push({ t: "Digits swapped for letters (like 0 for o) can hide a fake name.", lvl: "warn" });
  }
  const brand = KNOWN_BRANDS.find(b => n.includes(norm(b)));
  if (brand && !trusted) {
    score += 5; reasons.push({ t: `Name contains “${brand}”. Verify it with the venue before joining.`, lvl: "warn" });
  }

  // 3. Signal strength
  if (signal >= 95) {
    score += 10; reasons.push({ t: "Unusually strong signal. A rogue access point placed close to you can look like this.", lvl: "warn" });
  }

  // 4. Reported flags
  document.querySelectorAll("[data-flag]:checked").forEach(cb => {
    const f = FLAGS[cb.dataset.flag];
    score += f.pts;
    reasons.push({ t: f.msg, lvl: f.pts >= 30 ? "bad" : "warn" });
  });

  score = Math.max(0, Math.min(100, score));
  render(score, reasons);
}

function render(score, reasons) {
  let label, cls, color, advice;
  if (score < 30) {
    label = "Looks safe"; cls = "safe"; color = "var(--safe)";
    advice = ["Still avoid banking on public Wi-Fi.", "Use HTTPS sites and keep your device updated."];
  } else if (score < 60) {
    label = "Suspicious"; cls = "warn"; color = "var(--warn)";
    advice = ["Ask staff to confirm the exact network name.", "Use a VPN, or switch to mobile data.", "Do not log in to email or banking."];
  } else {
    label = "Likely fake"; cls = "bad"; color = "var(--bad)";
    advice = ["Disconnect now and choose “Forget this network”.", "Use mobile data instead.", "If you entered a password or card details, change them and contact your bank."];
  }

  $("empty").hidden = true;
  $("output").hidden = false;
  $("meterFill").style.width = score + "%";
  $("meterFill").style.background = color;
  $("verdict").textContent = label;
  $("verdict").className = "verdict " + cls;
  $("score").textContent = `Risk score: ${score} / 100`;

  $("reasons").innerHTML = reasons.length
    ? reasons.map(r => `<li class="${r.lvl}">${esc(r.t)}</li>`).join("")
    : "<li>No warning signs found from the details given.</li>";
  $("advice").innerHTML = advice.map(a => `<li>${a}</li>`).join("");
}

function esc(s) {
  return s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function resetAll() {
  document.querySelectorAll("input[type=text]").forEach(i => i.value = "");
  document.querySelectorAll("[data-flag]").forEach(c => c.checked = false);
  $("security").value = "wpa2";
  $("signal").value = 70; $("signalOut").textContent = 70;
  $("output").hidden = true; $("empty").hidden = false;
}

$("signal").addEventListener("input", e => $("signalOut").textContent = e.target.value);
$("analyze").addEventListener("click", analyze);
$("reset").addEventListener("click", resetAll);
