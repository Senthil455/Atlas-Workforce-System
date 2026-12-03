from types import SimpleNamespace
from unittest.mock import MagicMock

from crud import generate_offer_letter, render_offer_template


def test_candidate_name_is_escaped_in_body():
    subject, body = render_offer_template(
        "Offer for {{candidate_name}}",
        "<p>Dear {{candidate_name}}, welcome to {{company_name}}.</p>",
        {
            "candidate_name": "<img src=x onerror=alert(1)>",
            "company_name": "Atlas Workforce Systems",
        },
    )
    assert "<img" not in body
    assert "&lt;img src=x onerror=alert(1)&gt;" in body
    assert "Atlas Workforce Systems" in body
    # The subject is plain text, not an HTML document.
    assert subject == "Offer for <img src=x onerror=alert(1)>"


def test_address_and_notes_are_escaped():
    _, body = render_offer_template(
        "Offer",
        "<p>{{candidate_name}}</p><p>{{address}}</p><p>{{notes}}</p>",
        {
            "candidate_name": "Jane <script>alert(1)</script>",
            "address": "1 Main St <b>apt</b>",
            "notes": "Quotes \" and ' and & ampersand",
        },
    )
    assert "<script>" not in body
    assert "&lt;script&gt;" in body
    assert "&lt;b&gt;apt&lt;/b&gt;" in body
    assert "&amp;" in body
    assert "&#34;" in body or "&quot;" in body


def test_unknown_placeholders_are_left_alone():
    _, body = render_offer_template("Hi", "<p>{{candidate_name}} {{unknown}}</p>", {"candidate_name": "A"})
    assert "{{unknown}}" in body


def test_values_are_not_re_expanded():
    _, body = render_offer_template(
        "Hi",
        "<p>{{candidate_name}}</p>",
        {"candidate_name": "{{job_title}}", "job_title": "Engineer"},
    )
    # The injected placeholder must be escaped text, not expanded after the fact.
    assert body == "<p>{{job_title}}</p>" or "{{job_title}}" in body
    assert "Engineer" not in body


def test_generate_offer_letter_escapes_candidate_fields():
    candidate = SimpleNamespace(first_name="<img src=x onerror=alert(1)>", last_name="Doe")
    offer = SimpleNamespace(
        application_id="app-1",
        start_date=None,
        base_salary=None,
        signing_bonus=None,
    )
    template = SimpleNamespace(
        subject="Offer for {{candidate_name}}",
        body_template="<p>Hello {{candidate_name}}</p>",
        tenant_id="t1",
        is_default=True,
    )
    app = SimpleNamespace(candidate_id="cand-1", job_id="job-1")
    job = SimpleNamespace(title="Engineer", department="R&D")

    db = MagicMock()
    db.query.return_value.filter.return_value.first.side_effect = [
        offer, template, app, candidate, job,
    ]

    result = generate_offer_letter(db, "t1", "offer-1", "template-1")
    assert result is not None
    assert "<img" not in result["body"]
    assert "&lt;img src=x onerror=alert(1)&gt;" in result["body"]
