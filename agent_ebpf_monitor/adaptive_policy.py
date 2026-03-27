#!/usr/bin/env python3
import json
import math
import random
from pathlib import Path


def clamp(value, lo, hi):
    return max(lo, min(hi, value))


def dot(a, b):
    return sum(x * y for x, y in zip(a, b))


class ForgetfulBandit:
    """
    Lightweight contextual bandit with forgetting.

    - Each action has a linear score model.
    - Old knowledge decays over time via `forgetting`.
    - Action selection uses epsilon-greedy + UCB bonus.
    """

    def __init__(
        self,
        actions,
        dim,
        learning_rate=0.08,
        forgetting=0.995,
        exploration=0.10,
        ucb_alpha=0.35,
    ):
        self.actions = list(actions)
        self.dim = int(dim)
        self.learning_rate = float(learning_rate)
        self.forgetting = float(forgetting)
        self.exploration = float(exploration)
        self.ucb_alpha = float(ucb_alpha)
        self.weights = [[0.0 for _ in range(self.dim)] for _ in self.actions]
        self.counts = [0.0 for _ in self.actions]

    def select_action(self, context):
        if random.random() < self.exploration:
            idx = random.randrange(len(self.actions))
            return idx, self.actions[idx]

        best_idx = 0
        best_score = float("-inf")
        for idx in range(len(self.actions)):
            pred = dot(self.weights[idx], context)
            bonus = self.ucb_alpha / math.sqrt(self.counts[idx] + 1.0)
            score = pred + bonus
            if score > best_score:
                best_score = score
                best_idx = idx
        return best_idx, self.actions[best_idx]

    def update(self, action_idx, context, reward):
        # Forget old information globally.
        for i in range(len(self.actions)):
            self.counts[i] *= self.forgetting
            w = self.weights[i]
            for j in range(self.dim):
                w[j] *= self.forgetting

        # Online linear update for chosen action.
        pred = dot(self.weights[action_idx], context)
        err = reward - pred
        lr = self.learning_rate
        for j in range(self.dim):
            self.weights[action_idx][j] += lr * err * context[j]
        self.counts[action_idx] += 1.0

    def to_dict(self):
        return {
            "actions": self.actions,
            "dim": self.dim,
            "learning_rate": self.learning_rate,
            "forgetting": self.forgetting,
            "exploration": self.exploration,
            "ucb_alpha": self.ucb_alpha,
            "weights": self.weights,
            "counts": self.counts,
        }

    @classmethod
    def from_dict(cls, data):
        obj = cls(
            actions=data["actions"],
            dim=data["dim"],
            learning_rate=data.get("learning_rate", 0.08),
            forgetting=data.get("forgetting", 0.995),
            exploration=data.get("exploration", 0.10),
            ucb_alpha=data.get("ucb_alpha", 0.35),
        )
        obj.weights = data.get("weights", obj.weights)
        obj.counts = data.get("counts", obj.counts)
        return obj

    def save(self, path):
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), ensure_ascii=True, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path):
        p = Path(path)
        if not p.exists():
            return None
        return cls.from_dict(json.loads(p.read_text(encoding="utf-8")))
