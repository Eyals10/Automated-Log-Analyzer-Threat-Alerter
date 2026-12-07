#!/usr/bin/env python3
"""Builds the animated README pictures in docs/ (standard library only).

    python tools/make_visuals.py

Every number and log line below comes from sample_logs/sample_auth.log and the
detector's output on it. Change them here and rebuild if the tool changes.
"""

from html import escape
from pathlib import Path

DOCS = Path(__file__).resolve().parent.parent / "docs"

SANS = "'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "Consolas, Menlo, monospace"
NAVY1, NAVY2 = "#0E1A33", "#1D3461"
GREEN, ORANGE, RED, DARKRED = "#1E9E4A", "#E37400", "#D93025", "#A50E0E"
VIOLET = "#6C5CE7"
INK, MUTED, BORDER, LIGHT = "#1F2328", "#57606A", "#D0D7DE", "#F6F8FA"
SEVERITY = {"MEDIUM": ORANGE, "HIGH": RED, "CRITICAL": DARKRED}

REDUCED = "@media (prefers-reduced-motion: reduce) { * { animation: none !important; } }"


# --------------------------------------------------------------------------- helpers
def svg(w, h, css, body, label):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'role="img" aria-label="{escape(label)}"><style>{css}\n{REDUCED}</style>{body}</svg>\n')


def text(x, y, s, size=14, fill=INK, weight="normal", anchor="start", font=SANS, extra=""):
    return (f'<text x="{x}" y="{y}" font-family="{font}" font-size="{size}" fill="{fill}" '
            f'font-weight="{weight}" text-anchor="{anchor}" xml:space="preserve" {extra}>{escape(s)}</text>')


def pill(x, y, w, label, color, h=26, size=13, extra=""):
    return (f'<g {extra}><rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{h / 2}" fill="{color}"/>'
            + text(x + w / 2, y + h / 2 + size * 0.36, label, size, "#fff", "bold", "middle") + "</g>")


def box(x, y, w, h, title, lines, accent=VIOLET, extra=""):
    out = [f'<g {extra}><rect class="face" x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="#fff" '
           f'stroke="{BORDER}" stroke-width="1.5"/>',
           f'<rect x="{x + 14}" y="{y}" width="{w - 28}" height="4" rx="2" fill="{accent}"/>',
           text(x + w / 2, y + 30, title, 16, INK, "bold", "middle")]
    out += [text(x + w / 2, y + 54 + 19 * i, line, 12.5, MUTED, anchor="middle") for i, line in enumerate(lines)]
    return "".join(out) + "</g>"


def arrow(x1, y1, x2, y2, color="#8C959F", width=2, extra=""):
    return (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{width}" '
            f'marker-end="url(#head)" {extra}/>')


def keyframes(name, steps):
    """steps: list of (percent, css) in any order."""
    body = " ".join(f"{p:g}% {{ {css} }}" for p, css in sorted(steps))
    return f"@keyframes {name} {{ {body} }}"


def visible(name, start, end):
    """Opacity 1 only between start% and end%."""
    steps = [(0, "opacity:0"), (100, "opacity:0")] if start > 0 else [(0, "opacity:1"), (100, "opacity:0")]
    if start > 0:
        steps += [(start, "opacity:0"), (start + 0.5, "opacity:1")]
    steps += [(end, "opacity:1"), (min(end + 0.5, 100), "opacity:0")]
    return keyframes(name, steps)


def pop(name, at, out=94):
    return keyframes(name, [(0, "transform:scale(0); opacity:0"), (at, "transform:scale(0); opacity:0"),
                            (at + 2, "transform:scale(1.15); opacity:1"), (at + 3.5, "transform:scale(1); opacity:1"),
                            (out, "transform:scale(1); opacity:1"), (out + 3, "transform:scale(0); opacity:0"),
                            (100, "transform:scale(0); opacity:0")])


def gauge(cx, cy, r, name, label_size=0):
    """Severity gauge: MEDIUM / HIGH / CRITICAL arcs and a needle (finished look: CRITICAL)."""
    import math

    def pt(a, rr=r):
        return cx + rr * math.sin(math.radians(a)), cy - rr * math.cos(math.radians(a))

    out = []
    for a1, a2, color in ((-90, -31, ORANGE), (-29, 29, RED), (31, 90, DARKRED)):
        (x1, y1), (x2, y2) = pt(a1), pt(a2)
        out.append(f'<path d="M{x1:.1f},{y1:.1f} A{r},{r} 0 0 1 {x2:.1f},{y2:.1f}" fill="none" '
                   f'stroke="{color}" stroke-width="12" stroke-linecap="round"/>')
    out.append(f'<g class="{name}"><line x1="{cx}" y1="{cy}" x2="{cx}" y2="{cy - r + 16}" stroke="#fff" '
               f'stroke-width="4" stroke-linecap="round"/></g>')
    out.append(f'<circle cx="{cx}" cy="{cy}" r="7" fill="#fff"/>')
    return "".join(out)


GLOW = ('<filter id="glow" filterUnits="userSpaceOnUse" x="0" y="0" width="1200" height="600"><feGaussianBlur stdDeviation="3" '
        'result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>')
HEAD = ('<marker id="head" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" '
        'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#8C959F"/></marker>')


# --------------------------------------------------------------------------- hero
def hero():
    W, H, LOOP = 1200, 400, 12
    css = [f"* {{ animation-duration: {LOOP}s; animation-iteration-count: infinite; }}"]
    body = [f'<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{NAVY1}"/>'
            f'<stop offset="1" stop-color="{NAVY2}"/></linearGradient>{GLOW}</defs>',
            f'<rect width="{W}" height="{H}" rx="16" fill="url(#bg)"/>',
            text(60, 92, "Automated Log Analyzer", 40, "#fff", "bold"),
            text(60, 138, "& Threat Alerter", 40, "#A29BFE", "bold"),
            text(60, 180, "Finds SSH brute-force attacks in Linux auth logs,", 17, "#C9D3E6"),
            text(60, 204, "alerts the moment they start, and writes SIEM-ready reports.", 17, "#C9D3E6")]

    # severity pills pop in once
    for i, (name, w) in enumerate((("MEDIUM", 92), ("HIGH", 70), ("CRITICAL", 104))):
        x = 60 + sum((92, 70, 104)[:i]) + 12 * i
        body.append(pill(x, 228, w, name, SEVERITY[name], extra=f'class="pillin p{i}"'))
        css.append(f".p{i} {{ animation: pillin .5s cubic-bezier(.3,1.6,.6,1) {0.2 + 0.2 * i}s 1 both; }}")
    css.append(".pillin { transform-box: fill-box; transform-origin: center; }")
    css.append(keyframes("pillin", [(0, "transform:scale(0)"), (100, "transform:scale(1)")]))

    # gauge + counter for 198.51.100.9
    body.append(gauge(130, 365, 62, "needle"))
    css.append(".needle { transform-origin: 130px 365px; transform: rotate(60deg); animation-name: needle; "
               "animation-timing-function: cubic-bezier(.3,1.6,.6,1); }")
    css.append(keyframes("needle", [(0, "transform:rotate(-88deg)"), (38, "transform:rotate(-88deg)"),
                                    (41, "transform:rotate(-60deg)"), (58, "transform:rotate(-60deg)"),
                                    (61, "transform:rotate(60deg)"), (94, "transform:rotate(60deg)"),
                                    (99, "transform:rotate(-88deg)"), (100, "transform:rotate(-88deg)")]))
    body.append(text(220, 318, "failed logins from 198.51.100.9", 13, "#9FB0CC"))

    # log lines: real lines from sample_logs/sample_auth.log (host name dropped to fit)
    fails = ["14:41:02", "14:41:04", "14:41:08", "14:41:11", "14:41:15"]
    lines = [("Oct 11 12:03:00 sshd[20500]: Accepted publickey for deploy from 10.0.4.30", GREEN)]
    lines += [(f"Oct 11 {t} sshd[20446]: Failed password for root from 198.51.100.9", RED) for t in fails]
    lines += [("        ... 20 more failed logins from 198.51.100.9 ...", "#8B98AD"),
              ("Oct 11 14:42:49 sshd[20468]: Accepted password for root from 198.51.100.9", RED)]
    scan = [4, 10, 16, 22, 28, 34, 44, 52]           # % of the loop when the scanner reaches each line
    TX, TY = 610, 40
    body.append(f'<rect x="{TX}" y="{TY}" width="560" height="322" rx="12" fill="#0B1220" stroke="#2A3B5C"/>')
    for i, c in enumerate(("#FF5F57", "#FEBC2E", "#28C840")):
        body.append(f'<circle cx="{TX + 20 + 18 * i}" cy="{TY + 18}" r="5.5" fill="{c}"/>')
    body.append(text(TX + 280, TY + 23, "/var/log/auth.log", 13, "#8B98AD", anchor="middle", font=MONO))
    body.append(f'<line x1="{TX}" y1="{TY + 36}" x2="{TX + 560}" y2="{TY + 36}" stroke="#2A3B5C"/>')

    ys = [TY + 62 + 25 * i for i in range(len(lines))]
    # scanner bar (drawn under the text) with a small magnifying glass at the right edge
    stops = [(0, f"transform:translateY({ys[0] - 16}px); opacity:0"), (3, f"transform:translateY({ys[0] - 16}px); opacity:0")]
    for s, y in zip(scan, ys):
        stops += [(s, f"transform:translateY({y - 16}px); opacity:1"), (s + 3, f"transform:translateY({y - 16}px); opacity:1")]
    stops += [(60, f"transform:translateY({ys[-1] - 16}px); opacity:0"), (100, f"transform:translateY({ys[-1] - 16}px); opacity:0")]
    css.append(".scan { opacity: 0; animation-name: scan; animation-timing-function: ease-in-out; }")
    css.append(keyframes("scan", stops))
    body.append(f'<g class="scan"><rect x="{TX + 6}" y="0" width="548" height="22" rx="5" fill="{VIOLET}" '
                f'fill-opacity=".28" stroke="{VIOLET}" stroke-opacity=".7"/>'
                f'<circle cx="{TX + 538}" cy="10" r="6" fill="none" stroke="#C7C2FF" stroke-width="2"/>'
                f'<line x1="{TX + 542}" y1="14" x2="{TX + 548}" y2="20" stroke="#C7C2FF" stroke-width="2.5"/></g>')

    for i, ((line, color), s, y) in enumerate(zip(lines, scan, ys)):
        css.append(f".l{i} {{ fill: {color}; animation-name: l{i}; }}")
        css.append(keyframes(f"l{i}", [(0, "fill:#8B98AD"), (s + 1, "fill:#8B98AD"), (s + 2, f"fill:{color}"),
                                        (94, f"fill:{color}"), (98, "fill:#8B98AD"), (100, "fill:#8B98AD")]))
        node = text(TX + 18, y, line, 12.5, color, font=MONO, extra=f'class="l{i}"')
        if i == len(lines) - 1:   # the successful login after the brute force shakes
            node = f'<g class="shake">{node}</g>'
            css.append(".shake { animation-name: shake; }")
            css.append(keyframes("shake", [(0, "transform:translateX(0)"), (54, "transform:translateX(0)"),
                                           (55, "transform:translateX(-5px)"), (56, "transform:translateX(5px)"),
                                           (57, "transform:translateX(-4px)"), (58, "transform:translateX(3px)"),
                                           (59, "transform:translateX(0)"), (100, "transform:translateX(0)")]))
        body.append(node)

    # counter 0..5 then 25 (finished look: 25)
    steps = [(0, scan[1] + 2)] + [(scan[k] + 2, scan[k + 1] + 2) for k in range(1, 6)] + [(scan[6] + 2, 94)]
    for value, (a, b) in zip(["0", "1", "2", "3", "4", "5", "25"], steps):
        cls = f"n{value}"
        css.append(f".{cls} {{ opacity: {1 if value == '25' else 0}; animation-name: {cls}; }}")
        css.append(visible(cls, a, b))
        body.append(text(220, 362, value, 40, "#fff", "bold", extra=f'class="{cls}"'))

    # tool output: the real alert lines, shortened
    oy = TY + 62 + 25 * len(lines) + 4
    body.append(f'<line x1="{TX + 14}" y1="{oy - 14}" x2="{TX + 546}" y2="{oy - 14}" stroke="#2A3B5C" stroke-dasharray="4 4"/>')
    body.append(pill(TX + 14, oy - 6, 404, "[ALERT] 198.51.100.9  5 failed logins (threshold 5)", ORANGE,
                     h=24, size=12.5, extra='class="pop alert"'))
    body.append(pill(TX + 14, oy + 24, 532, "[CRITICAL] 198.51.100.9 logged in as 'root' after 25 failed attempts",
                     DARKRED, h=24, size=12.5, extra='class="pop crit"'))
    css.append(".pop { transform-box: fill-box; transform-origin: center; }")
    css.append(".alert { animation-name: alert; } .crit { animation-name: crit; }")
    css.append(pop("alert", 38))
    css.append(pop("crit", 58))
    return svg(W, H, "\n".join(css), "".join(body),
               "Banner: Automated Log Analyzer and Threat Alerter. An auth.log scan turns five failed root logins "
               "from 198.51.100.9 red, raises an ALERT, then flags the later successful root login as CRITICAL.")


# --------------------------------------------------------------------------- pipeline
def pipeline():
    W, H, LOOP = 1200, 440, 12
    BW, GAP, BY, BH, X0 = 150, 52, 150, 110, 20
    MIDY = BY + BH / 2
    names = [("Input", ["auth.log / secure", ".gz rotated logs", "journalctl (stdin)"]),
             ("1. Parse", ["regex per sshd line", "IPv4 and IPv6", "\"repeated N times\""]),
             ("2. Detect", ["IP -> counter", "threshold (default 5)", "optional --window"]),
             ("3. Enrich", ["GeoIP, flagged IPs", "cached lookups", "private IPs stay local"]),
             ("4. Report", ["sorted by severity", "terminal table", "CSV / JSON / JSONL"]),
             ("SIEM", ["Splunk", "Elastic Filebeat", "or a spreadsheet"])]
    bx = [X0 + k * (BW + GAP) for k in range(6)]
    cx = [x + BW / 2 for x in bx]
    arrive = [6 + 16 * k for k in range(5)]                        # dot reaches arrow k
    lit = [(0, 9)] + [(a + 5, a + 18) for a in arrive]             # box k is lit in this range
    lit[5] = (arrive[4] + 5, 94)

    css = [f"* {{ animation-duration: {LOOP}s; animation-iteration-count: infinite; }}"]
    body = [f"<defs>{GLOW}{HEAD}</defs>",
            f'<rect width="{W}" height="{H}" rx="16" fill="{LIGHT}" stroke="{BORDER}"/>',
            text(X0 + 4, 44, "From a log line to an alert", 20, INK, "bold"),
            text(X0 + 4, 68, "Each line goes through four steps. Outside help is only asked for flagged IPs.", 14, MUTED)]

    # side elements: GeoIP source (above Enrich), live alerts (below Detect), results (below Report)
    gx = cx[3]
    body.append(f'<rect x="{gx - 115}" y="88" width="230" height="40" rx="12" fill="#fff" stroke="{BORDER}" stroke-dasharray="5 4"/>')
    body.append(text(gx, 113, "ipinfo.io API  or  offline .mmdb", 13, INK, anchor="middle"))
    body.append(f'<line class="dash geo" x1="{gx}" y1="128" x2="{gx}" y2="{BY}" stroke="{VIOLET}" stroke-width="2" stroke-dasharray="5 4"/>')
    ax = cx[2]
    body.append(f'<line class="dash live" x1="{ax}" y1="{BY + BH}" x2="{ax}" y2="318" stroke="{VIOLET}" stroke-width="2" stroke-dasharray="5 4"/>')
    body.append(f'<rect x="{ax - 120}" y="318" width="240" height="66" rx="12" fill="#fff" stroke="{BORDER}" stroke-dasharray="5 4"/>')
    body.append(text(ax, 343, "Live in the terminal", 14, INK, "bold", "middle"))
    body.append(text(ax, 366, "[ALERT] at the threshold", 12.5, ORANGE, "bold", "middle", MONO))
    body.append(text(ax, 382, "[CRITICAL] login after it", 12.5, DARKRED, "bold", "middle", MONO))
    rx = cx[4]
    body.append(f'<line x1="{rx}" y1="{BY + BH}" x2="{rx}" y2="318" stroke="#8C959F" stroke-width="1.5" stroke-dasharray="5 4"/>')
    body.append(text(rx, 338, "Result on the sample log", 13, MUTED, anchor="middle"))
    for i, (label, w) in enumerate((("2 MEDIUM", 92), ("2 HIGH", 74), ("1 CRITICAL", 106))):
        x = rx - 142 + sum((92, 74, 106)[:i]) + 8 * i
        body.append(pill(x, 350, w, label, list(SEVERITY.values())[i], extra=f'class="pop r{i}"'))
        css.append(f".r{i} {{ animation-name: r{i}; }}")
        css.append(pop(f"r{i}", 82 + 3 * i))
    css.append(".pop { transform-box: fill-box; transform-origin: center; }")
    for cls, (a, b) in (("geo", lit[3]), ("live", lit[2])):
        css.append(f".{cls} {{ stroke-opacity: .35; animation-name: {cls}; animation-timing-function: linear; }}")
        css.append(keyframes(cls, [(0, "stroke-opacity:.35; stroke-dashoffset:0"), (a, "stroke-opacity:.35; stroke-dashoffset:0"),
                                   (a + 1, "stroke-opacity:1"), (b, "stroke-opacity:1; stroke-dashoffset:-90"),
                                   (b + 1, "stroke-opacity:.35"), (100, "stroke-opacity:.35; stroke-dashoffset:-90")]))

    # boxes
    for k, ((title, lines), x) in enumerate(zip(names, bx)):
        a, b = lit[k]
        body.append(box(x, BY, BW, BH, title, lines, extra=f'class="b{k}"'))
        css.append(f".b{k} .face {{ animation-name: b{k}; }}")
        css.append(keyframes(f"b{k}", [(0, f"stroke:{BORDER}; fill:#fff"), (max(a - 0.01, 0), f"stroke:{BORDER}; fill:#fff"),
                                       (a + 1, f"stroke:{VIOLET}; fill:#F1EFFF"), (b, f"stroke:{VIOLET}; fill:#F1EFFF"),
                                       (b + 2, f"stroke:{BORDER}; fill:#fff"), (100, f"stroke:{BORDER}; fill:#fff")]))
    if lit[0][0] == 0:   # first box starts lit
        css[-1] = keyframes("b0", [(0, f"stroke:{VIOLET}; fill:#F1EFFF"), (lit[0][1], f"stroke:{VIOLET}; fill:#F1EFFF"),
                                   (lit[0][1] + 2, f"stroke:{BORDER}; fill:#fff"), (100, f"stroke:{BORDER}; fill:#fff")])

    # arrows, pulse trail and the travelling dot (it only stops on arrows, never on a box)
    for k, a in enumerate(arrive):
        x1, x2 = bx[k] + BW + 3, bx[k + 1] - 4
        L = x2 - x1
        body.append(arrow(x1, MIDY, x2, MIDY))
        body.append(f'<line class="pulse u{k}" x1="{x1}" y1="{MIDY}" x2="{x2}" y2="{MIDY}" stroke="{VIOLET}" '
                    f'stroke-width="4" stroke-linecap="round" stroke-dasharray="{L} {L}" filter="url(#glow)"/>')
        css.append(f".u{k} {{ opacity: 0; animation-name: u{k}; }}")
        css.append(keyframes(f"u{k}", [(0, f"opacity:0; stroke-dashoffset:{L}"), (a, f"opacity:1; stroke-dashoffset:{L}"),
                                       (a + 4, f"opacity:1; stroke-dashoffset:{L / 2}"), (a + 9, f"opacity:1; stroke-dashoffset:{L / 2}"),
                                       (a + 12, "opacity:1; stroke-dashoffset:0"), (a + 20, "opacity:0; stroke-dashoffset:0"),
                                       (100, "opacity:0; stroke-dashoffset:0")]))
        mid = (x1 + x2) / 2
        dot = [(0, f"transform:translateX({x1}px); opacity:0"), (a, f"transform:translateX({x1}px); opacity:0"),
               (a + 1, f"transform:translateX({x1 + 4}px); opacity:1"), (a + 4, f"transform:translateX({mid}px); opacity:1"),
               (a + 9, f"transform:translateX({mid}px); opacity:1"), (a + 12, f"transform:translateX({x2 - 6}px); opacity:1"),
               (a + 13, f"transform:translateX({x2 - 6}px); opacity:0"), (100, f"transform:translateX({x2 - 6}px); opacity:0")]
        css.append(keyframes(f"d{k}", dot))
        for j, (r, op, delay) in enumerate(((7, 1, 0), (5.5, .55, .06), (4.5, .35, .12), (3.5, .2, .18))):
            body.append(f'<circle class="dot" cx="0" cy="{MIDY}" r="{r}" fill="{VIOLET}" fill-opacity="{op}" '
                        f'style="animation-name:d{k}; animation-delay:{delay}s"' + (' filter="url(#glow)"' if j == 0 else "") + "/>")
    css.append(".dot { opacity: 0; animation-timing-function: ease-in-out; }")
    return svg(W, H, "\n".join(css), "".join(body),
               "Pipeline: log input goes through Parse, Detect, Enrich (GeoIP from ipinfo.io or an offline database) "
               "and Report, then to a SIEM. Detect prints live ALERT and CRITICAL lines. On the sample log the "
               "result is 2 MEDIUM, 2 HIGH and 1 CRITICAL IP.")


# --------------------------------------------------------------------------- tricks
def tricks():
    W, LOOP = 1200, 12
    rows = [
        (["sshd[20014]: message repeated 5 times:",
          "[ Failed password for root from 203.0.113.45 port 56131 ssh2]"],
         "5 failed logins from 203.0.113.45", "rsyslog compression is unwrapped", "+5", ORANGE),
        (["Failed password for invalid user x from 8.8.8.8 port 1",
          "    from 203.0.113.5 port 5 ssh2"],
         "Source IP: 203.0.113.5", "a username can't fake the IP", "Fake IP ignored", GREEN),
        (["vsftpd[901]: pam_unix(vsftpd:auth): Failed password for ftp",
          "    from 192.0.2.99"],
         "Not an sshd line: not counted", "FTP and IMAP failures are ignored", "Ignored", GREEN),
        (["Failed password for root from ::ffff:192.0.2.55 port 1 ssh2"],
         "Source IP: 192.0.2.55", "IPv4-mapped IPv6 joins the IPv4 counter", "Same IP", GREEN),
        (["Invalid user oracle from 198.51.100.77 port 40022",
          "# server has PasswordAuthentication no"],
         "Own invalid-user counter", "5 probes flag the IP on their own", "Flagged", ORANGE),
        (["Accepted password for root from 198.51.100.9 port 44122",
          "# same IP had 25 failed logins before"],
         "The brute force may have worked", "the IP is raised to CRITICAL", "CRITICAL", DARKRED),
    ]
    RY, RH, RG = 92, 70, 10
    H = RY + len(rows) * (RH + RG) + 14
    css = [f"* {{ animation-duration: {LOOP}s; animation-iteration-count: infinite; }}",
           ".pop { transform-box: fill-box; transform-origin: center; }"]
    body = [f"<defs>{GLOW}</defs>",
            f'<rect width="{W}" height="{H}" rx="16" fill="{LIGHT}" stroke="{BORDER}"/>',
            text(40, 48, "What the log says", 18, INK, "bold"),
            text(740, 48, "What the detector sees", 18, VIOLET, "bold"),
            text(40, 72, "Real line formats from the sample log and the tests", 13, MUTED)]
    for k, (left, result, note, tag, color) in enumerate(rows):
        y, t = RY + k * (RH + RG), 3 + 12 * k
        out = [f'<rect x="20" y="{y}" width="{W - 40}" height="{RH}" rx="12" fill="#fff" stroke="{BORDER}"/>']
        ly = y + (RH / 2 + 5 if len(left) == 1 else 30)
        out += [text(40, ly + 20 * i, s, 13, MUTED if s.startswith("#") else INK, font=MONO) for i, s in enumerate(left)]
        out.append(f'<g class="ar a{k}">' + f'<line x1="652" y1="{y + RH / 2}" x2="712" y2="{y + RH / 2}" stroke="{VIOLET}" '
                   f'stroke-width="3" stroke-linecap="round"/><path d="M708,{y + RH / 2 - 7} L718,{y + RH / 2} L708,{y + RH / 2 + 7}" '
                   f'fill="none" stroke="{VIOLET}" stroke-width="3" stroke-linecap="round"/></g>')
        out.append(text(740, y + 31, result, 15, INK, "bold"))
        out.append(text(740, y + 52, note, 13, MUTED))
        tw = 16 + 8.2 * len(tag)
        out.append(pill(W - 40 - tw, y + RH / 2 - 13, tw, tag, color, extra=f'class="pop t{k}"'))
        body.append(f'<g class="row w{k}">' + "".join(out) + "</g>")
        css.append(f".w{k} {{ animation-name: w{k}; }} .a{k} {{ animation-name: a{k}; }} .t{k} {{ animation-name: t{k}; }}")
        css.append(keyframes(f"w{k}", [(0, "opacity:0; transform:translateX(-30px)"), (t, "opacity:0; transform:translateX(-30px)"),
                                       (t + 3, "opacity:1; transform:translateX(0)"), (94, "opacity:1; transform:translateX(0)"),
                                       (98, "opacity:0; transform:translateX(0)"), (100, "opacity:0")]))
        css.append(keyframes(f"a{k}", [(0, "opacity:0; transform:translateX(-20px)"), (t + 3, "opacity:0; transform:translateX(-20px)"),
                                       (t + 6, "opacity:1; transform:translateX(0)"), (100, "opacity:1; transform:translateX(0)")]))
        css.append(pop(f"t{k}", t + 6))
    css.append(".row, .ar { animation-timing-function: ease-in-out; }")
    return svg(W, H, "\n".join(css), "".join(body),
               "Six log lines and what the detector makes of them: rsyslog repeats count as 5 attempts, a fake IP "
               "inside a username is ignored, FTP failures are not counted, ::ffff: addresses join the IPv4 address, "
               "invalid-user probes flag an IP, and a login after a brute force is CRITICAL.")


# --------------------------------------------------------------------------- result cards (static)
def card(severity, ip, fails, users, lines):
    W, H, color = 500, 380, SEVERITY[severity]
    body = [f'<rect x="1" y="1" width="{W - 2}" height="{H - 2}" rx="20" fill="#fff" stroke="{BORDER}" stroke-width="2"/>',
            f'<path d="M1,21 a20,20 0 0 1 20,-20 h{W - 42} a20,20 0 0 1 20,20 v51 h-{W - 2} z" fill="{color}"/>',
            text(30, 50, severity, 30, "#fff", "bold"),
            text(30, 122, ip, 32, INK, "bold", font=MONO),
            text(30, 172, "Failed logins", 20, MUTED), text(W - 30, 172, str(fails), 26, INK, "bold", "end"),
            text(30, 212, "Top usernames", 20, MUTED), text(W - 30, 212, users, 20, INK, "bold", "end", MONO),
            f'<line x1="30" y1="238" x2="{W - 30}" y2="238" stroke="{BORDER}" stroke-width="2"/>']
    body += [text(30, 278 + 34 * i, s, 22, INK if i == 0 else MUTED, "bold" if i == 0 else "normal") for i, s in enumerate(lines)]
    return svg(W, H, "", "".join(body), f"{severity} result card for {ip}")


def main():
    DOCS.mkdir(exist_ok=True)
    files = {
        "hero.svg": hero(),
        "pipeline.svg": pipeline(),
        "tricks.svg": tricks(),
        # numbers from the summary table of: python ssh_bruteforce_detector.py sample_logs/sample_auth.log
        "card-medium.svg": card("MEDIUM", "192.0.2.10", 8, "root(8)",
                                ["Low and slow", "8 tries spread over about 7 hours", "flagged at the 5th failure"]),
        "card-high.svg": card("HIGH", "203.0.113.45", 360, "root(360)",
                              ["Fast brute force", "360 failures, 10x the threshold", "rsyslog repeats counted"]),
        "card-critical.svg": card("CRITICAL", "198.51.100.9", 25, "root(25)",
                                  ["Possible compromise", "root logged in at 14:42:49", "after 25 failed attempts"]),
    }
    for name, content in files.items():
        (DOCS / name).write_text(content, encoding="utf-8")
        print(f"docs/{name}  {len(content.encode()) / 1024:.1f} KB")


if __name__ == "__main__":
    main()
