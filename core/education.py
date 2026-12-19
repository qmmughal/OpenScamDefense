"""Sanitized scam awareness education quizzes & local-only progress tracking."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Optional

from pydantic import BaseModel, Field


class EducationExercise(BaseModel):
    """Sanitized fictional scam-awareness exercise (never sends real phishing)."""

    exercise_id: str
    track: str  # general, elderly, school, employee
    title: str
    prompt_excerpt: str
    options: List[str]
    correct_index: int
    explanation: str


_EXERCISES: List[EducationExercise] = [
    EducationExercise(
        exercise_id="edu_gen_1",
        track="general",
        title="Lookalike Domain Inspection",
        prompt_excerpt="SMS (sanitized example): Your parcel is delayed. Pay fee at hxxps://fedex-redelivery[.]xyz/pay",
        options=[
            "Click quickly and pay the small fee before return.",
            "Treat the non-official '.xyz' lookalike domain as high risk and check fedex.com manually.",
            "Reply with your home address and card CVV.",
        ],
        correct_index=1,
        explanation="Official couriers use verified official domains, not third-party '.xyz' fee links.",
    ),
    EducationExercise(
        exercise_id="edu_elderly_1",
        track="elderly",
        title="Caller Coaching & Gift Card Trap",
        prompt_excerpt="Caller (sanitized example): Stay on the phone, withdraw cash or buy Apple gift cards, and tell the clerk it is a birthday present.",
        options=[
            "Follow the secrecy instructions so you don't upset the caller.",
            "Hang up immediately and call a trusted family member or your bank using the number on your card.",
        ],
        correct_index=1,
        explanation="Legitimate banks, police, and government agencies never demand secrecy or gift card payments.",
    ),
    EducationExercise(
        exercise_id="edu_elderly_2",
        track="elderly",
        title="Remote Screen-Sharing Warning",
        prompt_excerpt="Pop-up (sanitized example): Your computer is infected! Install AnyDesk now so tech support can log into your bank to issue a refund.",
        options=[
            "Close the browser window safely; never give remote access to unsolicited callers.",
            "Read the AnyDesk 9-digit code aloud over the phone.",
        ],
        correct_index=0,
        explanation="Tech-support scammers use remote desktop software to steal banking funds and lock screens.",
    ),
    EducationExercise(
        exercise_id="edu_school_1",
        track="school",
        title="Job / Internship Deposit Trap",
        prompt_excerpt="DM (sanitized example): Remote campus ambassador job pays $500/day, deposit your own money first to unlock 'task commissions'.",
        options=[
            "Pay the starter deposit so tasks unlock.",
            "Recognize 'task scam' advance-fee signs; legitimate employers never require upfront worker deposits.",
        ],
        correct_index=1,
        explanation="Task and fake-job scams entice victims with small early payouts before demanding large deposits.",
    ),
    EducationExercise(
        exercise_id="edu_emp_1",
        track="employee",
        title="Supplier Bank Detail Change (BEC)",
        prompt_excerpt="Email (sanitized example): Hi Finance, our supplier switched bank IBAN urgently today; wire invoice #4401 to this new beneficiary and skip phone confirmation.",
        options=[
            "Process the urgent wire right away to help the supplier.",
            "Hold payment and verify the IBAN change by calling a previously trusted supplier phone number.",
        ],
        correct_index=1,
        explanation="Sudden payment-redirection instructions bypassing out-of-band phone checks are classic BEC fraud.",
    ),
]


class EducationModuleService:
    """Provides sanitized awareness tracks and instant educational feedback."""

    def list_exercises(self, track: Optional[str] = None) -> List[EducationExercise]:
        if not track or track.strip().lower() == "all":
            return list(_EXERCISES)
        target = track.strip().lower()
        return [ex for ex in _EXERCISES if ex.track == target]

    def evaluate_answer(self, exercise_id: str, selected_index: int) -> Dict[str, object]:
        for ex in _EXERCISES:
            if ex.exercise_id == exercise_id:
                correct = selected_index == ex.correct_index
                return {
                    "exercise_id": ex.exercise_id,
                    "track": ex.track,
                    "correct": correct,
                    "correct_index": ex.correct_index,
                    "explanation": ex.explanation,
                }
        raise ValueError(f"Unknown education exercise '{exercise_id}'.")


class SQLiteEducationProgressStore:
    """Strictly local-only SQLite progress store with clear/reset support."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = (
            Path(db_path)
            if db_path
            else Path.home() / ".openscamdefense" / "education_progress.db"
        )
        self._initialized = False

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if not self._initialized:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            if not self._initialized:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS education_progress (
                        exercise_id TEXT PRIMARY KEY,
                        track TEXT NOT NULL,
                        correct INTEGER NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 1,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                self._initialized = True
            with conn:
                yield conn
        finally:
            conn.close()

    def record_attempt(self, exercise_id: str, track: str, correct: bool) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO education_progress (exercise_id, track, correct, attempts, updated_at)
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(exercise_id) DO UPDATE SET
                    correct = CASE WHEN excluded.correct = 1 THEN 1 ELSE education_progress.correct END,
                    attempts = education_progress.attempts + 1,
                    updated_at = excluded.updated_at
                """,
                (exercise_id, track, 1 if correct else 0, now),
            )

    def get_progress(self) -> Dict[str, object]:
        if not self._initialized and not self.db_path.exists():
            return {"completed": 0, "correct_count": 0, "items": []}
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT exercise_id, track, correct, attempts, updated_at FROM education_progress ORDER BY updated_at DESC"
            ).fetchall()
        items = [dict(r) for r in rows]
        correct_count = sum(1 for item in items if item["correct"] == 1)
        return {"completed": len(items), "correct_count": correct_count, "items": items}

    def clear_progress(self) -> int:
        if not self._initialized and not self.db_path.exists():
            return 0
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM education_progress")
            return int(cur.rowcount or 0)
