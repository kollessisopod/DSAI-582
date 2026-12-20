#!/usr/bin/env python3
"""Optional paper-ready evaluation plots from measured CSVs (requires matplotlib)."""
import argparse
import csv
from pathlib import Path


def rows(path):
    with open(path,encoding='utf-8',newline='') as f:return list(csv.DictReader(f))


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--metrics',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    try:import matplotlib.pyplot as plt
    except ImportError:raise SystemExit('matplotlib missing; install it in a separate analysis venv, not the model venv')
    src=rows(a.metrics/'summary.csv')
    src=[r for r in src if r['split']=='holdout']
    if not src:raise SystemExit('No holdout metrics yet')
    names=[r['model']+' / '+r['variant'] for r in src]
    raw=[float(r['model_diagnosis_accuracy']) for r in src]
    final=[float(r['final_diagnosis_accuracy']) for r in src]
    x=list(range(len(names)))
    fig,ax=plt.subplots(figsize=(max(8,len(names)*1.7),5))
    ax.bar([v-.2 for v in x],raw,.38,label='Model original')
    ax.bar([v+.2 for v in x],final,.38,label='Final guarded')
    ax.set_xticks(x,names,rotation=25,ha='right');ax.set_ylim(0,1.05)
    ax.set_ylabel('Exact finding accuracy');ax.set_title('Frozen held-out evaluation')
    ax.legend();fig.tight_layout();fig.savefig(a.out/'accuracy_comparison.png',dpi=200);plt.close(fig)
    t=[r for r in src if r.get('wall_p50_seconds') not in ('','None')]
    if t:
        fig,ax=plt.subplots(figsize=(max(8,len(t)*1.7),5))
        ax.bar(range(len(t)),[float(r['wall_p50_seconds']) for r in t])
        ax.set_xticks(range(len(t)),[r['model']+' / '+r['variant'] for r in t],rotation=25,ha='right')
        ax.set_ylabel('Per-case wall p50 (seconds)');ax.set_title('Latency, excluding one-time model load')
        fig.tight_layout();fig.savefig(a.out/'latency_comparison.png',dpi=200);plt.close(fig)
    cases=rows(a.metrics/'per_case.csv')
    relevant=[r for r in cases if r['split']=='holdout' and r['variant']=='full_logs']
    if relevant:
        fig,ax=plt.subplots(figsize=(8,5))
        ax.scatter([int(r['tool_records']) for r in relevant],[float(r['wall_seconds']) for r in relevant])
        ax.set_xlabel('Diagnostic tool records');ax.set_ylabel('Per-case wall seconds');ax.set_title('Tool-use / latency trade-off')
        fig.tight_layout();fig.savefig(a.out/'tool_latency_scatter.png',dpi=200);plt.close(fig)
    print('Saved chart PNGs to',a.out)

if __name__=='__main__':main()
