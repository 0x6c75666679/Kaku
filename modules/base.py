"""
Base helpers for async/background execution in KAKU modules.
Ensures UI stays responsive during AWS scans.
"""

def run_async_fallback(work_fn, done_fn):
    """Fallback when run_async not injected: run synchronously."""
    try:
        result = work_fn()
        done_fn(result, None)
    except Exception as e:
        done_fn(None, e)
