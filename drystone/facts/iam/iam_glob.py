"""Exact IAM glob matching helpers.

IAM glob syntax is smaller than Python ``fnmatch``: ``*`` matches any
sequence, ``?`` matches one character, and every other character is literal.
Bracket classes are not special. Policy variables are tokenized so callers can
reason about them without treating their contents as glob syntax.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str
    value: str = ""


def _tokens(pattern: str) -> tuple[_Token, ...]:
    tokens: list[_Token] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("${", index):
            end = pattern.find("}", index + 2)
            if end != -1:
                body = pattern[index + 2 : end]
                raw = pattern[index : end + 1]
                if body in {"*", "?", "$"}:
                    tokens.append(_Token("literal", body))
                else:
                    tokens.append(_Token("variable", raw))
                index = end + 1
                continue
        char = pattern[index]
        if char == "*":
            tokens.append(_Token("star"))
        elif char == "?":
            tokens.append(_Token("question"))
        else:
            tokens.append(_Token("literal", char))
        index += 1
    return tuple(tokens)


def iam_glob_has_policy_variable(pattern: str) -> bool:
    """Return whether the pattern contains a variable rather than a literal escape."""
    return "${" in pattern and any(token.kind == "variable" for token in _tokens(pattern))


def _epsilon_closure(states: set[int], tokens: tuple[_Token, ...]) -> set[int]:
    closed = set(states)
    changed = True
    while changed:
        changed = False
        for state in tuple(closed):
            if state < len(tokens) and tokens[state].kind == "star" and state + 1 not in closed:
                closed.add(state + 1)
                changed = True
    return closed


def _advance(states: set[int], tokens: tuple[_Token, ...], char: str) -> set[int]:
    next_states: set[int] = set()
    for state in states:
        if state >= len(tokens):
            continue
        token = tokens[state]
        if token.kind == "star":
            next_states.add(state)
        elif token.kind == "question":
            next_states.add(state + 1)
        elif token.kind == "literal" and token.value == char:
            next_states.add(state + 1)
    return _epsilon_closure(next_states, tokens)


def iam_glob_match(pattern: str, text: str) -> bool:
    """Return whether ``pattern`` matches ``text`` using IAM glob semantics."""
    tokens = _tokens(pattern)
    states = _epsilon_closure({0}, tokens)
    index = 0
    while index < len(text):
        consumed_variable = False
        for state in tuple(states):
            if state < len(tokens) and tokens[state].kind == "variable":
                value = tokens[state].value
                if text.startswith(value, index):
                    states = _epsilon_closure((states - {state}) | {state + 1}, tokens)
                    index += len(value)
                    consumed_variable = True
                    break
        if consumed_variable:
            continue
        states = _advance(states, tokens, text[index])
        if not states:
            return False
        index += 1
    states = _epsilon_closure(states, tokens)
    return len(tokens) in states


def iam_glob_states_after(pattern: str, text: str) -> tuple[object, frozenset[int]]:
    """Return tokenized pattern and NFA states after consuming ``text``."""
    tokens = _tokens(pattern)
    states = _epsilon_closure({0}, tokens)
    index = 0
    while index < len(text):
        consumed_variable = False
        for state in tuple(states):
            if state < len(tokens) and tokens[state].kind == "variable":
                value = tokens[state].value
                if text.startswith(value, index):
                    states = _epsilon_closure((states - {state}) | {state + 1}, tokens)
                    index += len(value)
                    consumed_variable = True
                    break
        if consumed_variable:
            continue
        states = _advance(states, tokens, text[index])
        if not states:
            return tokens, frozenset()
        index += 1
    return tokens, frozenset(_epsilon_closure(states, tokens))


def iam_glob_can_accept_after(pattern: str, text: str) -> bool:
    """Return whether the pattern can still accept some suffix after ``text``."""
    _, states = iam_glob_states_after(pattern, text)
    return bool(states)


def iam_glob_has_bare_trailing_star_after(pattern: str, text: str) -> bool:
    """Return whether ``text`` reaches a final ``*`` that can match all suffixes."""
    tokens, states = iam_glob_states_after(pattern, text)
    if not states:
        return False
    return any(
        state < len(tokens)
        and tokens[state].kind == "star"
        and all(token.kind == "star" for token in tokens[state:])
        for state in states
    )
