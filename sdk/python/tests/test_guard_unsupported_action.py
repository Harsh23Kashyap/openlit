"""Guards that cannot transform text must reject ``action="redact"``.

PromptInjection, TopicRestriction and Schema document only ``deny``/``warn``.
Before this, ``redact`` was accepted, the pipeline reported a redaction, and
the text passed through unchanged.
"""

import pytest

from openlit.guard._base import GuardConfigError
from openlit.guard.moderation import Moderation
from openlit.guard.pii import PII
from openlit.guard.prompt_injection import PromptInjection
from openlit.guard.schema import Schema
from openlit.guard.topic_restriction import TopicRestriction


def _topic_guard(action):
    return TopicRestriction(
        classifier=lambda text: "sports", denied=["sports"], action=action
    )


@pytest.mark.parametrize(
    "make_guard",
    [
        lambda action: PromptInjection(action=action),
        _topic_guard,
        lambda action: Schema(action=action, json_mode=True),
    ],
)
def test_redact_is_rejected_at_construction(make_guard):
    with pytest.raises(GuardConfigError, match="does not support action 'redact'"):
        make_guard("redact")


@pytest.mark.parametrize(
    "make_guard",
    [
        lambda action: PromptInjection(action=action),
        _topic_guard,
        lambda action: Schema(action=action, json_mode=True),
    ],
)
@pytest.mark.parametrize("action", ["allow", "deny", "warn"])
def test_documented_actions_still_construct(make_guard, action):
    assert make_guard(action).action.value == action


def test_redacting_guards_still_accept_redact():
    assert PII(action="redact").action.value == "redact"
    assert Moderation(action="redact").action.value == "redact"
