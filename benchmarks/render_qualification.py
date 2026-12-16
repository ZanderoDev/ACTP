"""Render the release chart from provider usage and local soak data. Requires CairoSVG."""
from pathlib import Path
import json
import cairosvg

root = Path(__file__).resolve().parents[1]
data = json.loads((root / 'results/qualification.json').read_text())
rows = json.loads((root / 'results' / data['paired_source']).read_text())['results']
arms = [[r for r in rows if r['arm'] == name] for name in ('full', 'tiered')]
if len(arms[0]) != 6 or any(len({r['id'] for r in group}) != 6 for group in arms) or (
        {r['id'] for r in arms[0]} != {r['id'] for r in arms[1]}):
    raise ValueError('Expected six matched documents')
totals = [sum(r['total_tokens'] for r in group) for group in arms]
soak = data['soak']
parts = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 600" width="1200" height="600">',
         '<rect width="1200" height="600" rx="18" fill="#0a1422"/>']
white, muted, mint = '#f0f5fa', '#adc1d8', '#71e1bd'


def label(x, y, text, size=22, color=white, weight=400):
    parts.append(f'<text x="{x}" y="{y}" font-family="DejaVu Sans" font-size="{size}" '
                 f'font-weight="{weight}" fill="{color}">{text}</text>')


label(54, 58, 'ACTP     /     LIVE EXTRACTION                                    SIX MATCHED DOCUMENTS', 19, mint, 700)
label(54, 121, 'Total API tokens', 44, white, 700)
label(862, 119, f'{1-totals[1]/totals[0]:.2%} fewer', 34, mint, 700)
for i, group in enumerate(arms):
    y = 186 + i * 104
    label(54, y, ['Full document', 'ACTP tiered'][i], 23, white, 700)
    label(315, y, f"{totals[i]:,} tokens", 23)
    label(598, y, f"{sum(r['outcome']=='exact' for r in group)}/6 exact")
    label(835, y, f"{sum(r['ms'] for r in group)/1000:.3f} s API time")
    parts.append(f'<rect x="54" y="{y+19}" width="{1090*totals[i]/max(totals):.1f}" height="20" rx="5" fill="{[muted,mint][i]}"/>')
label(54, 385, 'gpt-6.2-astra   /   Input + output tokens. One tiered result was resolved locally.', 20, muted)
parts.append('<path d="M54 425H1146" stroke="#42556a"/>')
label(54, 471, 'GATEWAY     /     LINUX LOOPBACK     /     20 CLIENTS     /     NO MODEL CALLS', 19, muted, 700)
for x, value in zip((54, 325, 680, 945), (f"{soak['seconds']/60:.0f} min", f"{soak['requests']:,} requests",
                                        f"{soak['failures']} errors", f"{soak['p95_ms']:.2f} ms")):
    label(x, 543, value, 32, white, 700)
label(945, 575, 'P95 latency', 17, muted)
svg = '\n'.join(parts + ['</svg>']) + '\n'
(root / 'assets/actp_benchmark_analysis.svg').write_text(svg)
png = cairosvg.svg2png(bytestring=svg.encode())
for folder in ('assets', 'docs/assets'):
    (root / folder / 'actp_benchmark_analysis.png').write_bytes(png)
