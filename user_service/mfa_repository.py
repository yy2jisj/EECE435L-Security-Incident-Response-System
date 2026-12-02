"""Database access for multi-factor authentication (Service 1, Sprint II).

Implemented by: Adam Yahya

Every function accepts an optional open connection so several steps can run in
one transaction (for example: count a failed attempt and lock the account).
"""
from common.db import execute, fetch_one


def get_mfa(user_id, conn=None):
    """Return the user's MFA row, or ``None`` if they never enrolled."""
    return fetch_one("SELECT * FROM user_mfa WHERE user_id = ?", (user_id,), conn)


def start_enrollment(user_id, salt, conn=None):
    """Create or replace a pending enrollment with a new salt."""
    execute(
        "INSERT INTO user_mfa (user_id, seed_salt, status) VALUES (?, ?, 'Pending') "
        "ON CONFLICT (user_id) DO UPDATE SET seed_salt = excluded.seed_salt, "
        "status = 'Pending', last_used_step = NULL, failed_attempts = 0, "
        "locked_until = NULL, created_at = datetime('now'), enabled_at = NULL",
        (user_id, salt), conn,
    )


def enable(user_id, step, code_hashes, conn):
    """Turn a pending enrollment on and store a fresh set of recovery codes."""
    execute(
        "UPDATE user_mfa SET status = 'Enabled', enabled_at = datetime('now'), "
        "last_used_step = ?, failed_attempts = 0, locked_until = NULL "
        "WHERE user_id = ?",
        (step, user_id), conn,
    )
    execute("DELETE FROM mfa_recovery_codes WHERE user_id = ?", (user_id,), conn)
    conn.executemany(
        "INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (?, ?)",
        [(user_id, code_hash) for code_hash in code_hashes],
    )


def remove(user_id, conn=None):
    """Delete the user's enrollment, recovery codes and pending challenges."""
    execute("DELETE FROM mfa_challenges WHERE user_id = ?", (user_id,), conn)
    execute("DELETE FROM mfa_recovery_codes WHERE user_id = ?", (user_id,), conn)
    return execute("DELETE FROM user_mfa WHERE user_id = ?", (user_id,), conn)


def count_unused_recovery_codes(user_id, conn=None):
    row = fetch_one(
        "SELECT COUNT(*) AS remaining FROM mfa_recovery_codes "
        "WHERE user_id = ? AND used_at IS NULL",
        (user_id,), conn,
    )
    return row["remaining"]


def use_recovery_code(user_id, code_hash, conn):
    """Mark a recovery code as used. Return True if it was valid and unused."""
    changed = conn.execute(
        "UPDATE mfa_recovery_codes SET used_at = datetime('now') "
        "WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
        (user_id, code_hash),
    ).rowcount
    return changed == 1


def record_success(user_id, step, conn):
    """Reset the failure counter; remember the TOTP step to stop replays."""
    if step is None:
        execute("UPDATE user_mfa SET failed_attempts = 0, locked_until = NULL "
                "WHERE user_id = ?", (user_id,), conn)
    else:
        execute("UPDATE user_mfa SET failed_attempts = 0, locked_until = NULL, "
                "last_used_step = ? WHERE user_id = ?", (step, user_id), conn)


def record_failure(user_id, lock_threshold, locked_until, conn):
    """Count a wrong code. Lock MFA when the threshold is reached.

    :return: the new number of consecutive failures.
    """
    execute("UPDATE user_mfa SET failed_attempts = failed_attempts + 1 "
            "WHERE user_id = ?", (user_id,), conn)
    failures = fetch_one("SELECT failed_attempts FROM user_mfa WHERE user_id = ?",
                         (user_id,), conn)["failed_attempts"]
    if failures >= lock_threshold:
        execute("UPDATE user_mfa SET locked_until = ?, failed_attempts = 0 "
                "WHERE user_id = ?", (locked_until, user_id), conn)
    return failures


def create_challenge(user_id, token_hash, expires_at, conn=None):
    """Store a new login challenge. Older challenges of the user are removed,
    so only the most recent password login can be completed."""
    execute("DELETE FROM mfa_challenges WHERE user_id = ?", (user_id,), conn)
    execute(
        "INSERT INTO mfa_challenges (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        (token_hash, user_id, expires_at), conn,
    )


def get_challenge(token_hash, conn=None):
    return fetch_one("SELECT * FROM mfa_challenges WHERE token_hash = ?",
                     (token_hash,), conn)


def count_challenge_failure(challenge_id, conn):
    execute("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE challenge_id = ?",
            (challenge_id,), conn)
    return fetch_one("SELECT attempts FROM mfa_challenges WHERE challenge_id = ?",
                     (challenge_id,), conn)["attempts"]


def consume_challenge(challenge_id, now, conn):
    execute("UPDATE mfa_challenges SET consumed_at = ? WHERE challenge_id = ?",
            (now, challenge_id), conn)
