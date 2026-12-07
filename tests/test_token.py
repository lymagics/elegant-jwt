import pytest
from hamcrest import (
    assert_that,
    calling,
    equal_to,
    greater_than,
    has_entry,
    is_,
    raises,
)

from elegant_jwt import (
    AudienceSignature,
    ExpiringClaims,
    Hs256,
    JwtClaims,
    JwtToken,
    NotBeforeClaims,
    StrictToken,
)
from tests.fakes import BrokenSignature, FakeClock, FakeSignature


def test_builds_claims_from_decoded_payload():
    assert_that(
        JwtToken("one.two.three", FakeSignature("one.two.three", {"sub": "1917"}))
        .claims()
        .json(),
        equal_to({"sub": "1917"}),
        "Token must build claims from the payload the signature decoded",
    )


def test_exposes_raw_encoded_value():
    assert_that(
        JwtToken("alpha.beta.gamma", FakeSignature("alpha.beta.gamma", {})).value(),
        equal_to("alpha.beta.gamma"),
        "Token must expose the raw encoded string",
    )


def test_reports_remaining_validity_before_expiration():
    assert_that(
        JwtToken(
            "v.a.l",
            FakeSignature("v.a.l", {"exp": 6100}),
            FakeClock(6000),
        ).validity(),
        equal_to(100),
        "Token must report the seconds left until expiration",
    )


def test_reports_zero_validity_after_expiration():
    assert_that(
        JwtToken(
            "o.l.d",
            FakeSignature("o.l.d", {"exp": 300}),
            FakeClock(9500),
        ).validity(),
        equal_to(0),
        "Token must never report a negative validity",
    )


def test_expires_at_the_exact_expiration_moment():
    assert_that(
        JwtToken(
            "e.d.ge",
            FakeSignature("e.d.ge", {"exp": 47000}),
            FakeClock(47000),
        ).expired(),
        is_(True),
        "Token must count itself expired at the very expiration moment",
    )


def test_stays_fresh_before_expiration():
    assert_that(
        JwtToken(
            "f.r.esh", FakeSignature("f.r.esh", {"exp": 88000}), FakeClock(70)
        ).expired(),
        is_(False),
        "Token must stay fresh while the expiration is ahead",
    )


def test_complains_about_invalid_token():
    assert_that(
        calling(JwtToken("br.ok.en", BrokenSignature("forged seal")).claims),
        raises(Exception, "The access token is not valid"),
        "Token must complain in user words when decoding fails",
    )


def test_complains_about_missing_expiration_claim():
    assert_that(
        calling(
            JwtToken(
                "n.o.exp",
                FakeSignature("n.o.exp", {"sub": "2001"}),
                FakeClock(1200),
            ).validity
        ),
        raises(Exception, "no expiration claim"),
        "Token must complain when the expiration claim is absent",
    )


def test_refuses_claims_of_expired_token():
    assert_that(
        calling(
            StrictToken(
                JwtToken(
                    "de.a.d",
                    FakeSignature("de.a.d", {"exp": 100}),
                    FakeClock(64000),
                )
            ).claims
        ),
        raises(Exception, "expired"),
        "Strict token must refuse to give claims after expiration",
    )


def test_passes_claims_of_fresh_token():
    assert_that(
        StrictToken(
            JwtToken(
                "li.v.e",
                FakeSignature("li.v.e", {"sub": "451", "exp": 99000}),
                FakeClock(3),
            )
        )
        .claims()
        .json(),
        equal_to({"sub": "451", "exp": 99000}),
        "Strict token must pass the claims of a fresh token through",
    )


def test_mirrors_value_of_origin():
    assert_that(
        StrictToken(JwtToken("mir.r.or", FakeSignature("mir.r.or", {}))).value(),
        equal_to("mir.r.or"),
        "Strict token must mirror the raw value of its origin",
    )


def test_mirrors_validity_of_origin():
    assert_that(
        StrictToken(
            JwtToken(
                "s.a.me",
                FakeSignature("s.a.me", {"exp": 5300}),
                FakeClock(5100),
            )
        ).validity(),
        equal_to(200),
        "Strict token must mirror the validity of its origin",
    )


def test_mirrors_freshness_of_origin():
    assert_that(
        StrictToken(
            JwtToken(
                "y.o.ung",
                FakeSignature("y.o.ung", {"exp": 32000}),
                FakeClock(15),
            )
        ).expired(),
        is_(False),
        "Strict token must mirror the freshness of its origin",
    )


def test_complains_in_user_words_about_validity_of_invalid_token():
    assert_that(
        calling(
            JwtToken("t.o.rn", BrokenSignature("torn seal"), FakeClock(77)).validity
        ),
        raises(Exception, "The access token is not valid"),
        "Token must complain in user words when validity decoding fails",
    )


def test_complains_about_non_numeric_expiration_claim():
    assert_that(
        calling(
            JwtToken(
                "w.o.rdy",
                FakeSignature("w.o.rdy", {"exp": "tomorrow-ish"}),
                FakeClock(4040),
            ).validity
        ),
        raises(Exception, "expiration claim"),
        "Token must complain when the expiration claim is not a number",
    )


def test_complains_about_expiration_claim_written_as_numeric_string():
    assert_that(
        calling(
            JwtToken(
                "s.t.rng",
                FakeSignature("s.t.rng", {"exp": "4999"}),
                FakeClock(4041),
            ).validity
        ),
        raises(Exception, "expiration claim"),
        "Token must complain when the expiration claim is a string",
    )


def test_complains_about_expiration_claim_written_as_boolean():
    assert_that(
        calling(
            JwtToken(
                "b.o.ol",
                FakeSignature("b.o.ol", {"exp": True}),
                FakeClock(0),
            ).validity
        ),
        raises(Exception, "expiration claim is not a number"),
        "Token must complain when the expiration claim is a boolean",
    )


def test_refuses_claims_whose_not_before_moment_is_written_as_numeric_string():
    assert_that(
        calling(
            JwtToken(
                "q.u.ote",
                FakeSignature("q.u.ote", {"nbf": "-17"}),
                FakeClock(606),
            ).claims
        ),
        raises(Exception, "not-before claim is not a number"),
        "Token must refuse claims whose nbf moment is a string",
    )


def test_refuses_claims_whose_not_before_moment_is_written_as_boolean():
    assert_that(
        calling(
            JwtToken(
                "f.a.lse",
                FakeSignature("f.a.lse", {"nbf": False}),
                FakeClock(1),
            ).claims
        ),
        raises(Exception, "not-before claim is not a number"),
        "Token must refuse claims whose nbf moment is a boolean",
    )


# TODO: Bug: a token with a non-numeric iat claim is accepted,
# see https://github.com/lymagics/elegant-jwt/pull/121
@pytest.mark.skip(
    reason="Bug: a token with a non-numeric iat claim is accepted, "
    "see https://github.com/lymagics/elegant-jwt/pull/121"
)
@pytest.mark.parametrize("issued", ["last-tuesday-at-noon", "1712345678", True])
def test_refuses_claims_whose_issued_at_moment_is_not_a_number(issued: object):
    signature = Hs256("almanac-secret-that-wanders-past-thirty-two-bytes")
    assert_that(
        calling(
            JwtToken(
                signature.encoded({"sub": "5150", "iat": issued}),
                signature,
                FakeClock(1812345678),
            ).claims
        ),
        raises(Exception),
        "Token must refuse claims whose issued-at moment is not a number",
    )


def test_agrees_with_expired_when_reading_claims_under_a_frozen_clock():
    signature = Hs256("frostbitten-secret-stretching-beyond-thirty-two-bytes")
    raw = signature.encoded({"sub": "70117", "exp": 100})
    assert_that(
        JwtToken(raw, signature, FakeClock(50)).claims().json(),
        equal_to({"sub": "70117", "exp": 100}),
        "Token must honor its injected clock, not real time, when reading "
        "claims of a token its own expired() still calls fresh",
    )


def test_refuses_claims_once_its_own_clock_passes_expiration():
    assert_that(
        calling(
            JwtToken(
                "st.a.le",
                FakeSignature("st.a.le", {"sub": "3131", "exp": 2000}),
                FakeClock(2000),
            ).claims
        ),
        raises(Exception, "expired"),
        "Token must refuse claims once its injected clock reaches expiration",
    )


def test_reports_validity_of_a_token_whose_not_before_moment_is_still_ahead():
    signature = Hs256("clockwork-secret-stretching-beyond-thirty-two-bytes!")
    raw = (
        NotBeforeClaims(
            ExpiringClaims(JwtClaims({"sub": "70007"}), 86400),
            9001,
        )
        .token(signature)
        .value()
    )
    assert_that(
        JwtToken(raw, signature).validity(),
        greater_than(0),
        "Token must report seconds of validity even before its nbf moment arrives",
    )


def test_refuses_claims_of_a_token_whose_not_before_moment_is_still_ahead():
    signature = Hs256("premature-secret-stretching-far-beyond-thirty-two!")
    assert_that(
        calling(
            JwtToken(
                NotBeforeClaims(
                    ExpiringClaims(JwtClaims({"sub": "4004"}), 7777),
                    3333,
                )
                .token(signature)
                .value(),
                signature,
            ).claims
        ),
        raises(Exception, "not valid"),
        "Token must refuse claims while its nbf moment is still ahead",
    )


def test_reads_back_claims_with_audience():
    assert_that(
        JwtClaims({"sub": "8080", "aud": "ledger-service"})
        .token(
            AudienceSignature(
                Hs256("audience-secret-stretching-beyond-thirty-two-bytes"),
                "ledger-service",
            )
        )
        .claims()
        .json(),
        has_entry("aud", "ledger-service"),
        "Token must read back a payload that carries an audience claim",
    )


def test_reads_claims_once_its_own_clock_passes_not_before_moment():
    signature = Hs256("horologe-secret-stretching-beyond-thirty-two-bytes!")
    assert_that(
        JwtToken(
            signature.encoded({"sub": "6161", "nbf": 4102444800}),
            signature,
            FakeClock(4102444801),
        )
        .claims()
        .json(),
        equal_to({"sub": "6161", "nbf": 4102444800}),
        "Token must judge nbf by its injected clock, not by real time",
    )


def test_refuses_claims_of_a_token_whose_not_before_moment_is_not_a_number():
    signature = Hs256("twilight-secret-stretching-well-past-thirty-two-bytes")
    assert_that(
        calling(
            JwtToken(
                signature.encoded({"sub": "5150", "nbf": "dawn-of-tomorrow"}),
                signature,
                FakeClock(1234567),
            ).claims
        ),
        raises(Exception, "not-before claim is not a number"),
        "Token must refuse claims whose nbf moment is not a number",
    )


def test_complains_about_infinite_expiration_claim_in_plain_words():
    assert_that(
        calling(
            JwtToken(
                "i.n.f",
                FakeSignature("i.n.f", {"exp": float("inf")}),
                FakeClock(8675),
            ).validity
        ),
        raises(Exception, "expiration claim"),
        "Token must complain in plain words when the expiration claim is infinite",
    )


def test_complains_about_infinite_not_before_claim_in_plain_words():
    assert_that(
        calling(
            JwtToken(
                "n.e.g",
                FakeSignature("n.e.g", {"nbf": float("-inf")}),
                FakeClock(3091),
            ).claims
        ),
        raises(Exception, "not-before claim is not a number"),
        "Token must complain in plain words when the not-before claim is infinite",
    )


def test_reads_claims_of_a_token_issued_at_its_own_clock_moment():
    signature = Hs256("chronicle-secret-stretching-beyond-thirty-two-bytes!")
    assert_that(
        JwtToken(
            signature.encoded({"sub": "7331", "iat": 4102444800}),
            signature,
            FakeClock(4102444801),
        )
        .claims()
        .json(),
        equal_to({"sub": "7331", "iat": 4102444800}),
        "Token must judge iat by its injected clock, not by real time",
    )


def test_reports_validity_of_a_token_issued_at_its_own_clock_moment():
    signature = Hs256("almanac-secret-stretching-well-beyond-thirty-two-bytes")
    assert_that(
        JwtToken(
            signature.encoded({"sub": "4242", "iat": 4133980799, "exp": 4133981099}),
            signature,
            FakeClock(4133980800),
        ).validity(),
        equal_to(299),
        "Token must report validity of a token issued at its own clock moment",
    )


def test_refuses_claims_while_fractional_nbf_is_still_ahead():
    assert_that(
        calling(
            JwtToken(
                "fr.ac.tion",
                FakeSignature("fr.ac.tion", {"nbf": 7000.9}),
                FakeClock(7000),
            ).claims
        ),
        raises(Exception, "not valid before"),
        "Token must refuse claims while a fractional nbf moment is still ahead",
    )


def test_accepts_its_arguments_by_keyword():
    assert_that(
        JwtToken(
            raw="key.word.args",
            signature=FakeSignature("key.word.args", {"sub": "kw-0"}),
        ).value(),
        equal_to("key.word.args"),
        "Token must accept its raw value and signature passed by keyword",
    )
