"""Contract of the pinned API or CLI, fixed independently of captured exit codes."""
# Code 0 for a negative API probe means upstream returned normally despite
# the injected fault. The candidate must still match streams and effects.
STAGES = {
    "watch.success": (130, ("cycle", "cycle", "interrupt", "reaped")),
    "retry.success": (130, ("unavailable", "cycle", "cycle", "interrupt", "reaped")),
    "expiry.success": (1, ("expired", "hook-delivered", "reaped")),
    "profiles.error": (0, ("duplicate-owner", "processed", "reaped")),
    "hook.error": (0, ("hook-started", "exit-7", "returned")),
    "smtp.error": (0, ("starttls", "refused", "returned")),
    "smtp-auth.error": (0, ("starttls", "login", "refused", "returned")),
    "cancel.error": (0, ("empty-post", "cancel", "returned")),
    "resume.error": (0, ("empty-post", "resume", "returned")),
}


def expected(group, key):
    if group == "automation" and key in STAGES:
        return STAGES[key][0]
    if key.endswith(".success"):
        return 0
    return None


def reached(key, events):
    return events == list(STAGES[key][1])
