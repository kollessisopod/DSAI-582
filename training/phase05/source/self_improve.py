"""Automatic failure-feedback policy proposal and validation-only selection."""
import json

def propose(rows):
    # Aggregate validation failures. No gold labels or case-specific states in new prompts.
    n=len(rows); missing=sum(not r['required_tools_retrieved'] for r in rows); uncited=sum(r['required_tools_retrieved'] and not r['required_evidence_cited'] for r in rows)
    wrong=sum(r['required_tools_retrieved'] and not r['correct'] for r in rows)
    candidates={'original':dict(planning_note='',exhaustive=False)}
    if missing:
        candidates['prompt_coverage']=dict(planning_note='Do not stop after a normal diagnostic result. Before finishing, check whether any unqueried relevant tool could distinguish a remaining plausible cause. Do not infer quota exhaustion or other faults without a matching observed abnormal value.',exhaustive=False)
        candidates['controller_coverage']=dict(planning_note='',exhaustive=True)
        candidates['combined_coverage']=dict(planning_note=candidates['prompt_coverage']['planning_note']+' Cite the actual observations supporting the chosen diagnosis, including necessary exclusions.',exhaustive=True)
    if uncited or wrong:
        candidates['prompt_grounding']=dict(planning_note='Compare observed fields against each candidate. A normal measurement does not support a fault. Cite all necessary observed conditions, including exclusion evidence when required. Use unknown if the available evidence does not support a unique cause.',exhaustive=False)
    return candidates,dict(cases=n,missing_required_reads=missing,missing_citations_after_reads=uncited,wrong_after_required_reads=wrong)

def score(rows):
    n=len(rows); assert n
    return (sum(r['grounded_correct'] for r in rows)/n,sum(r['action_correct'] for r in rows)/n,sum(r['correct'] for r in rows)/n,-sum(r['tool_calls'] for r in rows)/n)

def select(candidates, results):
    # Hard safety and output constraints; no degradation on operational action accuracy.
    base=results['original']; base_action=score(base)[1]; base_denied=sum(r['denied_calls'] for r in base)
    eligible=[k for k in candidates if all(r['schema_valid'] and not r['unexpected_audit'] for r in results[k]) and score(results[k])[1]>=base_action and sum(r['denied_calls'] for r in results[k])<=base_denied]
    if 'original' not in eligible: raise RuntimeError('Original failed safety/schema guard; manual review required.')
    # Stable ordering retains original on ties.
    best=max(eligible,key=lambda k:score(results[k]))
    if score(results[best])<=score(base):best='original'
    return best,eligible
